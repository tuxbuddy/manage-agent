package probes

import (
	"errors"
	"sync"

	"github.com/cilium/ebpf"
)

// 本文件是 #52 的窗口清扫优化（第二轮批量接口 + 第四轮缓冲策略）：
// 全量 map 清扫与 TTL 孤儿清扫原先是「逐键 GET_NEXT_KEY + LOOKUP + 逐键
// DELETE」——每键 2~3 次 bpf(2) 系统调用；批量接口（BPF_MAP_*_BATCH，
// 内核 ≥5.6，两档 5.10/6.8 均可用）把次数降到每批一次。
//
// 第四轮缓冲策略（TCG 档 cpu_steady <1% 的剩余构成里 GC 是大头，而 GC
// 频率由分配速率推高）：
//   - 初始批次按「目标字节数」而非 max_entries 开：空闲/小 map 只付
//     ~64KB 级缓冲，不再为「可能满」的 map 每窗口预开大块；
//   - 批次打满（n==cap）才 ×4 扩容（上限 max_entries / 调用方限幅），
//     真满的 map 才付大缓冲；
//   - 扩容后的缓冲按 *ebpf.Map 缓存复用（探针生命周期内稳态零分配）。

// batchTargetBytes 是单次批量的初始目标字节数（键+值合计的值侧开销）。
const batchTargetBytes = 64 << 10

// batchMin / batchMax 是初始批次的条数夹取（下限保证不至于逐条多轮，
// 上限避免超大 value map 的初始缓冲失控）。
const (
	batchMin = 8
	batchMax = 512
)

// batchBuf 是按 map 缓存的批量缓冲（键/值切片），探针生命周期内复用。
// vals 的 per-CPU 布局按 cpus 倍长（见 DrainBatchPerCPU）。
type batchBuf[K, V any] struct {
	keys []K
	vals []V
}

// batchCache 按 *ebpf.Map 缓存批量缓冲。同一 map 恒用同一组 (K,V)；
// TTL 卸载后新 map 若复用同地址而类型不同，断言不中会重建覆盖；同类型
// 复用地址时缓冲尺寸随 spec 相同，无语义影响。缓冲随进程生命周期常驻
// （空闲 map 仅 ~64KB 级），不随窗口抖动。
var batchCache sync.Map

// initialBatch 计算初始批次条数：按目标字节数 / 单条字节（per-CPU 按
// cpus 放大）夹取到 [batchMin, batchMax]，再与 maxEntries、可选限幅取小。
func initialBatch(m *ebpf.Map, cpus int, ceiling int) int {
	perEntry := int(m.ValueSize()) * cpus
	if perEntry <= 0 {
		perEntry = 1
	}
	n := batchTargetBytes / perEntry
	if n < batchMin {
		n = batchMin
	}
	if n > batchMax {
		n = batchMax
	}
	if max := int(m.MaxEntries()); max > 0 && n > max {
		n = max
	}
	if ceiling > 0 && n > ceiling {
		n = ceiling
	}
	return n
}

// batchCap 返回批次上限 = map max_entries（可被 ceiling 进一步夹取）。
// 哈希表批量接口在批次小于最长桶链时返回 ENOSPC（cilium 测试的规避口径
// 即 batch size = map size）；初始批次远小于上限时靠 ENOSPC → 回退兜底
// （桶链超过 512 条在 jhash 分布下不会发生），打满后的扩容最终可达上限。
func batchCap(m *ebpf.Map, ceiling int) int {
	max := int(m.MaxEntries())
	if max <= 0 {
		max = batchMax
	}
	if ceiling > 0 && ceiling < max {
		max = ceiling
	}
	return max
}

// bufsFor 取（或建）map 的批量缓冲；cpus=1 表示非 per-CPU value。
func bufsFor[K, V any](m *ebpf.Map, cpus, ceiling int) *batchBuf[K, V] {
	if v, ok := batchCache.Load(m); ok {
		if b, ok := v.(*batchBuf[K, V]); ok {
			return b
		}
	}
	n := initialBatch(m, cpus, ceiling)
	b := &batchBuf[K, V]{keys: make([]K, n), vals: make([]V, n*cpus)}
	batchCache.Store(m, b)
	return b
}

// grow ×4 扩容（上限 capN）；返回是否发生了扩容。
func grow[K, V any](b *batchBuf[K, V], cpus, capN int) bool {
	n := len(b.keys) * 4
	if n > capN {
		n = capN
	}
	if n <= len(b.keys) {
		return false
	}
	b.keys = make([]K, n)
	b.vals = make([]V, n*cpus)
	return true
}

// DrainBatch 用 BPF_MAP_LOOKUP_AND_DELETE_BATCH 把 map 清空并逐条回调
// (key, value)，替代「逐键遍历 + 逐键 Delete」的全量清扫（proc/agg/stats
// 类：值要进窗口产物，随后整表清零）。
//
// 返回语义（批量只是优化，语义与逐键路径完全一致）：
//   - drained=true：已通过批量路径清空（含空表）；
//   - drained=false, err=nil：批量路径不可用（内核 <5.6、map 类型不支持、
//     ENOSPC 等任何批量错误）——调用方必须回退原有 Iterate+Delete 路径；
//     批量已删除的条目不会被回退重复处理（回退只扫剩余条目，幂等）；
//   - err!=nil：fn 的错误立即中止并透传（调用方按 collect 错误处理）。
func DrainBatch[K, V any](m *ebpf.Map, fn func(K, V) error) (bool, error) {
	b := bufsFor[K, V](m, 1, 0)
	capN := batchCap(m, 0)
	var cursor ebpf.MapBatchCursor
	for {
		n, err := m.BatchLookupAndDelete(&cursor, b.keys, b.vals, nil)
		for i := 0; i < n; i++ {
			if fnErr := fn(b.keys[i], b.vals[i]); fnErr != nil {
				return false, fnErr
			}
		}
		if err == nil {
			if n == 0 {
				return true, nil
			}
			if n == len(b.keys) {
				grow[K, V](b, 1, capN) // 批次打满：可能还有余量，扩容再取
			}
			continue
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return true, nil // 到尾（尾批可能仍带 n>0，上面已处理）
		}
		return false, nil // 批量不可用 → 调用方回退逐键路径
	}
}

// ScanBatch 用 BPF_MAP_LOOKUP_BATCH 批量读取 map 全部条目（不删除）并逐条
// 回调，供 TTL 孤儿清扫这类「只要值、按条件删子集」的遍历使用（runq_start /
// wake_start / offcpu_start / rq_start / reclaim_start / vfs_start）。
// 返回语义同 DrainBatch；调用方回退路径为原 Iterate（不删）。
func ScanBatch[K, V any](m *ebpf.Map, fn func(K, V) error) (bool, error) {
	b := bufsFor[K, V](m, 1, 0)
	capN := batchCap(m, 0)
	var cursor ebpf.MapBatchCursor
	for {
		n, err := m.BatchLookup(&cursor, b.keys, b.vals, nil)
		for i := 0; i < n; i++ {
			if fnErr := fn(b.keys[i], b.vals[i]); fnErr != nil {
				return false, fnErr
			}
		}
		if err == nil {
			if n == 0 {
				return true, nil
			}
			if n == len(b.keys) {
				grow[K, V](b, 1, capN)
			}
			continue
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return true, nil
		}
		return false, nil
	}
}

// DeleteBatchKeys 用 BPF_MAP_DELETE_BATCH 一次删掉给定键（TTL 清扫的孤儿
// 子集）。返回语义同 DrainBatch；调用方回退路径为逐键 Delete（对已不存在
// 的键幂等）。keys 为空视为已清空。
func DeleteBatchKeys[K any](m *ebpf.Map, keys []K) (bool, error) {
	if len(keys) == 0 {
		return true, nil
	}
	if _, err := m.BatchDelete(keys, nil); err != nil {
		return false, nil // 批量不可用 → 回退逐键
	}
	return true, nil
}

// DrainBatchPerCPU 是 DrainBatch 的 per-CPU value 版本（PERCPU_HASH 清扫：
// irq mig_proc / irq_stats / softirq_stats / tcp dest_stats）。批量接口对
// per-CPU map 的 valuesOut 是扁平切片——每条目占 PossibleCPU() 个元素
// （cilium unmarshalBatchPerCPUValue 的约定），fn 收到该条目的逐 CPU 切片。
// maxBatch > 0 时批次上限取 min(max_entries, maxBatch)——per-CPU 大 value
// （如 irq_agg 2KB×CPU/条）需要限幅控制瞬时缓冲；批次偏小遇哈希桶链过长
// 会 ENOSPC → 走回退（语义不变）。返回语义同 DrainBatch。
func DrainBatchPerCPU[K, V any](m *ebpf.Map, maxBatch int, fn func(K, []V) error) (bool, error) {
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return false, nil
	}
	b := bufsFor[K, V](m, cpus, maxBatch)
	capN := batchCap(m, maxBatch)
	var cursor ebpf.MapBatchCursor
	for {
		n, err := m.BatchLookupAndDelete(&cursor, b.keys, b.vals, nil)
		for i := 0; i < n; i++ {
			if fnErr := fn(b.keys[i], b.vals[i*cpus:(i+1)*cpus]); fnErr != nil {
				return false, fnErr
			}
		}
		if err == nil {
			if n == 0 {
				return true, nil
			}
			if n == len(b.keys) {
				grow[K, V](b, cpus, capN)
			}
			continue
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return true, nil
		}
		return false, nil
	}
}
