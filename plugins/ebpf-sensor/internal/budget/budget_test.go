package budget

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/cilium/ebpf"
)

// specWith 构造带指定 map 的内存 CollectionSpec（不触内核）。
func specWith(maps map[string]*ebpf.MapSpec) *ebpf.CollectionSpec {
	return &ebpf.CollectionSpec{Maps: maps}
}

func TestEstimateSpec(t *testing.T) {
	spec := specWith(map[string]*ebpf.MapSpec{
		// percpu array：1 × (32×8) × 4cpu = 1024
		"hist": {Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 8 * 32, MaxEntries: 1},
		// hash：16384 × (4 + 28 + 32) = 1048576
		"starts": {Type: ebpf.Hash, KeySize: 4, ValueSize: 28, MaxEntries: 16384},
		// lru：4096 × (4 + 288 + 32) = 1327104
		"procs": {Type: ebpf.LRUHash, KeySize: 4, ValueSize: 288, MaxEntries: 4096},
		// ringbuf：65536
		"events_map": {Type: ebpf.RingBuf, MaxEntries: 65536},
		// array（配置）：1 × 4
		"config": {Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1},
	})
	got := EstimateSpec(spec, 4)
	want := int64(1024 + 1048576 + 1327104 + 65536 + 4)
	if got != want {
		t.Fatalf("EstimateSpec = %d, want %d", got, want)
	}
	// 未知类型按 percpu hash 保守估算。
	unk := specWith(map[string]*ebpf.MapSpec{
		"x": {Type: ebpf.MapType(99), KeySize: 4, ValueSize: 8, MaxEntries: 10},
	})
	if got := EstimateSpec(unk, 4); got != 10*(4+8*4+32) {
		t.Fatalf("未知类型应按保守上界: %d", got)
	}
	// MaxEntries<=0 的 map 跳过（避免 0 值污染）。
	zero := specWith(map[string]*ebpf.MapSpec{
		"bad": {Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 0},
	})
	if got := EstimateSpec(zero, 4); got != 0 {
		t.Fatalf("MaxEntries=0 应跳过: %d", got)
	}
}

func TestBudgetReserveAndOverload(t *testing.T) {
	b := New(1 << 20) // 1 MiB
	if b.Limit() != 1<<20 {
		t.Fatalf("Limit = %d", b.Limit())
	}
	// 预留 600KiB：OK。
	if err := b.Reserve("a", 600<<10); err != nil {
		t.Fatalf("Reserve(a): %v", err)
	}
	// 再预留 600KiB：超限 → 结构化 OverLimitError。
	err := b.Reserve("b", 600<<10)
	var over *OverLimitError
	if !errors.As(err, &over) {
		t.Fatalf("应返回 OverLimitError，got %v", err)
	}
	if over.Probe != "b" || over.Estimate != 600<<10 || over.Limit != 1<<20 {
		t.Fatalf("OverLimitError 字段错误: %+v", over)
	}
	if !strings.Contains(err.Error(), "budget exceeded") {
		t.Fatalf("错误信息应可读: %v", err)
	}
	// 幂等：同名重复预留成功。
	if err := b.Reserve("a", 600<<10); err != nil {
		t.Fatalf("重复预留应幂等: %v", err)
	}
	if b.Used() != 600<<10 {
		t.Fatalf("Used = %d", b.Used())
	}
	names, vals := b.PerProbe()
	if len(names) != 1 || names[0] != "a" || vals[0] != 600<<10 {
		t.Fatalf("PerProbe = %v %v", names, vals)
	}
}

func TestBudgetDefaultLimit(t *testing.T) {
	if New(0).Limit() != DefaultBytes || New(-1).Limit() != DefaultBytes {
		t.Fatal("limit<=0 应取默认 32MiB")
	}
}

func TestBudgetConcurrentReserve(t *testing.T) {
	b := New(1 << 20)
	var wg sync.WaitGroup
	okCount := make(chan int, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			if err := b.Reserve(name, 256<<10); err == nil {
				okCount <- 1
			}
		}(fmt.Sprintf("p-%d", i))
	}
	wg.Wait()
	close(okCount)
	n := len(okCount)
	if n != 4 {
		t.Fatalf("1MiB/256KiB 应恰好容纳 4 个探针，实际 %d 个预留成功", n)
	}
	if b.Used() != 4*(256<<10) {
		t.Fatalf("Used = %d", b.Used())
	}
}

func TestCurrentCgroupPathNonFatal(t *testing.T) {
	// 非 Linux（或容器无 /proc）下返回错误而非 panic；Linux 下返回非空路径。
	path, err := CurrentCgroupPath()
	if err != nil {
		t.Logf("cgroup 不可读（非 Linux 属预期）: %v", err)
		return
	}
	if path == "" {
		t.Fatal("cgroup 路径不应为空")
	}
}
