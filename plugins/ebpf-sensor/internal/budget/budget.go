// Package budget 实现 ebpf-sensor 的 BPF map 内存预算核算（manage-agent#14）。
//
// 预算模型：每个探针在加载前用未实例化的 CollectionSpec 逐 map 估算内核
// 内存占用（per-CPU map 按 CPU 数放大），Runner 按预算上限（默认 32 MiB）
// 逐探针预留；超限探针被拒绝加载并产生结构化 probe.status / budget.status
// 记录——观测组件绝不成为业务事故源头。
//
// 估算公式（有意的保守上界，忽略内核 slab 减免）：
//   - HASH / LRU_HASH:          MaxEntries × (KeySize + ValueSize + 32)
//   - PERCPU HASH / LRU:        MaxEntries × (KeySize + ValueSize×CPU + 32)
//   - ARRAY:                    MaxEntries × ValueSize
//   - PERCPU_ARRAY:             MaxEntries × ValueSize × CPU
//   - RINGBUF:                  MaxEntries（页对齐向上取整）
//   - PERF_EVENT_ARRAY:         MaxEntries × 8 × CPU
package budget

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
)

// DefaultBytes 是默认预算上限（32 MiB，#14 建议）。
const DefaultBytes int64 = 32 << 20

// Budget 是 sensor 级 map 内存预算（跨探针共享、按探针预留）。
type Budget struct {
	mu    sync.Mutex
	limit int64
	used  int64
	per   map[string]int64
}

// New 构造预算；limit <= 0 时取默认 32 MiB。
func New(limit int64) *Budget {
	if limit <= 0 {
		limit = DefaultBytes
	}
	return &Budget{limit: limit, per: map[string]int64{}}
}

// Limit 返回预算上限（字节）。
func (b *Budget) Limit() int64 { return b.limit }

// Used 返回已预留总量（字节）。
func (b *Budget) Used() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// OverLimitError 描述超预算的探针（结构化、可断言）。
type OverLimitError struct {
	Probe    string
	Estimate int64
	Reserved int64
	Limit    int64
}

func (e *OverLimitError) Error() string {
	return fmt.Sprintf("probe %s map budget exceeded: estimate %d bytes + reserved %d > limit %d",
		e.Probe, e.Estimate, e.Reserved, e.Limit)
}

// Reserve 为指定探针预留估算内存；超限返回 *OverLimitError（探针将被拒绝
// 加载并输出结构化原因）。同名重复预留取首次结果（幂等）。
func (b *Budget) Reserve(probe string, estimate int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, dup := b.per[probe]; dup {
		return nil
	}
	if b.used+estimate > b.limit {
		return &OverLimitError{Probe: probe, Estimate: estimate, Reserved: b.used, Limit: b.limit}
	}
	b.per[probe] = estimate
	b.used += estimate
	return nil
}

// PerProbe 返回按探针名排序的预留明细（供 budget.status 记录）。
func (b *Budget) PerProbe() ([]string, []int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	names := make([]string, 0, len(b.per))
	for n := range b.per {
		names = append(names, n)
	}
	sort.Strings(names)
	vals := make([]int64, len(names))
	for i, n := range names {
		vals[i] = b.per[n]
	}
	return names, vals
}

// EstimateSpec 估算 CollectionSpec 全部 map 的内核内存占用（字节）。
// cpus <= 0 时按 runtime CPU 数。
func EstimateSpec(spec *ebpf.CollectionSpec, cpus int) int64 {
	if cpus <= 0 {
		cpus = runtime.NumCPU()
	}
	var total int64
	for _, ms := range spec.Maps {
		if ms.MaxEntries <= 0 {
			continue
		}
		total += estimateMap(ms, cpus)
	}
	return total
}

// EstimateMap 估算单个 MapSpec 的内核内存占用（字节）；cpus <= 0 时按
// runtime CPU 数。供开销自观测（#83）逐 map 对照实际 memlock。
func EstimateMap(ms *ebpf.MapSpec, cpus int) int64 {
	if cpus <= 0 {
		cpus = runtime.NumCPU()
	}
	return estimateMap(ms, cpus)
}

func estimateMap(ms *ebpf.MapSpec, cpus int) int64 {
	vs := int64(ms.ValueSize)
	ks := int64(ms.KeySize)
	me := int64(ms.MaxEntries)
	switch ms.Type {
	case ebpf.Hash, ebpf.LRUHash:
		return me * (ks + vs + 32)
	case ebpf.LPMTrie:
		return me * (ks + vs + 64)
	case ebpf.Array, ebpf.ProgramArray, ebpf.ArrayOfMaps:
		return me * vs
	case ebpf.PerCPUHash, ebpf.LRUCPUHash:
		return me * (ks + vs*int64(cpus) + 32)
	case ebpf.PerCPUArray:
		return me * vs * int64(cpus)
	case ebpf.RingBuf:
		return me
	case ebpf.PerfEventArray:
		return me * 8 * int64(cpus)
	default:
		// 未知类型按 per-CPU hash 上界近似（保守）。
		return me * (ks + vs*int64(cpus) + 32)
	}
}

// CurrentCgroupPath 返回本进程的 cgroup 路径（/proc/self/cgroup 首个
// 层级行）；非 Linux 或不可读时返回错误（调用方如实记录 unknown，
// 不阻塞主流程）。cgroup 隔离部署说明见 README（#14 验收口径）。
func CurrentCgroupPath() (string, error) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) == 3 && parts[2] != "" {
			return parts[2], nil
		}
	}
	return "", fmt.Errorf("no cgroup entry in /proc/self/cgroup")
}
