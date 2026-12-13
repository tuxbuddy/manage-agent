package probes

import (
	"errors"

	"github.com/cilium/ebpf"
)

// 本文件是 #52 第二轮（TCG 档 cpu_steady ≤1%）的窗口清扫优化：
// 全量 map 清扫与 TTL 孤儿清扫原先是「逐键 GET_NEXT_KEY + LOOKUP + 逐键
// DELETE」——每键 2~3 次 bpf(2) 系统调用；批量接口（BPF_MAP_*_BATCH，
// 内核 ≥5.6，两档 5.10/6.8 均可用）把次数降到每批一次，量级下降。
// TCG 软件仿真下单次系统调用代价极高（矩阵 run 49146002422 accel=-accel
// 实证），syscall 次数就是 guest CPU。

// batchCap 返回批量操作的批次容量 = map max_entries。
// 哈希表批量接口在批次小于最长桶链时返回 ENOSPC（cilium 测试的规避口径
// 即 batch size = map size，顺序键聚集时小批次会踩中），按上限取批既
// 规避 ENOSPC 又让单次 syscall 尽量少。缓冲按窗口瞬时分配、窗口后即弃，
// 不常驻（GOMEMLIMIT 下由 GC 及时回收）。
func batchCap(m *ebpf.Map) int {
	if n := int(m.MaxEntries()); n > 0 {
		return n
	}
	return 256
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
//   - err!=fn：fn 的错误立即中止并透传（调用方按 collect 错误处理）。
func DrainBatch[K, V any](m *ebpf.Map, fn func(K, V) error) (bool, error) {
	var (
		cursor ebpf.MapBatchCursor
		keys   = make([]K, batchCap(m))
		vals   = make([]V, batchCap(m))
	)
	for {
		n, err := m.BatchLookupAndDelete(&cursor, keys, vals, nil)
		for i := 0; i < n; i++ {
			if fnErr := fn(keys[i], vals[i]); fnErr != nil {
				return false, fnErr
			}
		}
		if err == nil {
			if n == 0 {
				return true, nil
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
	var (
		cursor ebpf.MapBatchCursor
		keys   = make([]K, batchCap(m))
		vals   = make([]V, batchCap(m))
	)
	for {
		n, err := m.BatchLookup(&cursor, keys, vals, nil)
		for i := 0; i < n; i++ {
			if fnErr := fn(keys[i], vals[i]); fnErr != nil {
				return false, fnErr
			}
		}
		if err == nil {
			if n == 0 {
				return true, nil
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
// irq mig_proc / irq_stats / softirq_stats）。批量接口对 per-CPU map 的
// valuesOut 是扁平切片——每条目占 PossibleCPU() 个元素（cilium
// unmarshalBatchPerCPUValue 的约定），fn 收到该条目的逐 CPU 切片。
// maxBatch > 0 时批次容量取 min(max_entries, maxBatch)——per-CPU 大 value
// （如 irq_agg 2KB×CPU/条）按 max_entries 开批会让瞬时缓冲过大，这里给
// 调用方一个上限；批次偏小遇哈希桶链过长会 ENOSPC → 走回退（语义不变）。
// 返回语义同 DrainBatch。
func DrainBatchPerCPU[K, V any](m *ebpf.Map, maxBatch int, fn func(K, []V) error) (bool, error) {
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return false, nil
	}
	capN := batchCap(m)
	if maxBatch > 0 && maxBatch < capN {
		capN = maxBatch
	}
	var (
		cursor ebpf.MapBatchCursor
		keys   = make([]K, capN)
		vals   = make([]V, capN*cpus)
	)
	for {
		n, err := m.BatchLookupAndDelete(&cursor, keys, vals, nil)
		for i := 0; i < n; i++ {
			if fnErr := fn(keys[i], vals[i*cpus:(i+1)*cpus]); fnErr != nil {
				return false, fnErr
			}
		}
		if err == nil {
			if n == 0 {
				return true, nil
			}
			continue
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return true, nil
		}
		return false, nil
	}
}
