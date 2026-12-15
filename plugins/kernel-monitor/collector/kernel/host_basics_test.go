package kernel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// fixtureHostBasicsDirs 生成 host_basics 夹具：fs（file-nr/file-max）与
// kernel（entropy/tainted/pid_max）两个 sysctl 目录 + /proc/stat。
func fixtureHostBasicsDirs(t *testing.T) (fsDir, kernelDir, statPath string) {
	t.Helper()
	fsDir = t.TempDir()
	kernelDir = t.TempDir()
	write := func(dir, name, content string) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	write(fsDir, "file-nr", "19840\t0\t1048576\n")
	write(fsDir, "file-max", "1048576\n")
	write(kernelDir, "random/entropy_avail", "3584\n")
	write(kernelDir, "random/poolsize", "4096\n")
	write(kernelDir, "tainted", "4096\n") // 4096 = TAINT_OUT_OF_TREE_MODULE? 位掩码原值
	write(kernelDir, "pid_max", "4194304\n")
	statPath = filepath.Join(t.TempDir(), "stat")
	const statContent = `cpu  100 0 200 3000 0 0 0 0 0 0
cpu0 100 0 200 3000 0 0 0 0 0 0
intr 123456
ctxt 98765
btime 1600000000
processes 67890
procs_running 3
procs_blocked 1
`
	if err := os.WriteFile(statPath, []byte(statContent), 0o644); err != nil {
		t.Fatal(err)
	}
	return fsDir, kernelDir, statPath
}

func newHostBasicsTaskAt(fsDir, kernelDir, statPath string) *HostBasicsTask {
	cfg := &config.AppConfig{}
	cfg.HostBasics.Enabled = true
	cfg.HostBasics.Interval = 10
	task := NewHostBasicsTask(cfg)
	task.SysFsDir = fsDir
	task.SysKernelDir = kernelDir
	task.ProcStatPath = statPath
	return task
}

func hostBasicsByName(ms []*agent.Metric) map[string]float64 {
	out := map[string]float64{}
	for _, m := range ms {
		if m.NumValue != nil {
			out[m.Name] = *m.NumValue
		}
	}
	return out
}

func TestHostBasicsCollectFullSet(t *testing.T) {
	fsDir, kernelDir, statPath := fixtureHostBasicsDirs(t)
	got, err := newHostBasicsTaskAt(fsDir, kernelDir, statPath).DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	byName := hostBasicsByName(got)
	want := map[string]float64{
		"kernel_monitor.host_basics.files_allocated":        19840,
		"kernel_monitor.host_basics.files_max":              1048576, // 优先 file-max
		"kernel_monitor.host_basics.entropy_avail_bits":     3584,
		"kernel_monitor.host_basics.entropy_pool_size_bits": 4096,
		"kernel_monitor.host_basics.tainted":                4096,
		"kernel_monitor.host_basics.procs_running":          3,
		"kernel_monitor.host_basics.procs_blocked":          1,
		"kernel_monitor.host_basics.forks_total":            67890,
		"kernel_monitor.host_basics.pid_max":                4194304,
	}
	if len(byName) != len(want) {
		t.Fatalf("got %d metrics, want %d: %v", len(byName), len(want), byName)
	}
	for name, wantVal := range want {
		gotVal, ok := byName[name]
		if !ok {
			t.Fatalf("missing %s", name)
		}
		if gotVal != wantVal {
			t.Fatalf("%s = %v, want %v", name, gotVal, wantVal)
		}
	}
}

// TestHostBasicsFileMaxFallback file-max 缺失时用 file-nr 第 3 列回落。
func TestHostBasicsFileMaxFallback(t *testing.T) {
	fsDir, kernelDir, statPath := fixtureHostBasicsDirs(t)
	if err := os.Remove(filepath.Join(fsDir, "file-max")); err != nil {
		t.Fatal(err)
	}
	got, err := newHostBasicsTaskAt(fsDir, kernelDir, statPath).DoCollect(time.Now())
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	byName := hostBasicsByName(got)
	if v := byName["kernel_monitor.host_basics.files_max"]; v != 1048576 {
		t.Fatalf("files_max fallback = %v, want 1048576 (file-nr col 3)", v)
	}
}

// TestHostBasicsPartialMissing 逐项缺席不伪造 0：删 entropy/tainted 两个文件，
// 其余照常产出、整体不报错，被删项的序列缺席。
func TestHostBasicsPartialMissing(t *testing.T) {
	fsDir, kernelDir, statPath := fixtureHostBasicsDirs(t)
	if err := os.Remove(filepath.Join(kernelDir, "random", "entropy_avail")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(kernelDir, "tainted")); err != nil {
		t.Fatal(err)
	}
	got, err := newHostBasicsTaskAt(fsDir, kernelDir, statPath).DoCollect(time.Now())
	if err != nil {
		t.Fatalf("partial missing must not error: %v", err)
	}
	byName := hostBasicsByName(got)
	if _, ok := byName["kernel_monitor.host_basics.entropy_avail_bits"]; ok {
		t.Fatalf("entropy_avail must be absent, not faked to 0")
	}
	if _, ok := byName["kernel_monitor.host_basics.tainted"]; ok {
		t.Fatalf("tainted must be absent, not faked to 0")
	}
	if len(byName) != 7 {
		t.Fatalf("got %d metrics, want 7 (9 - 2 missing): %v", len(byName), byName)
	}
}

// TestHostBasicsUnsupportedAllMissing 全部数据源缺失 → 结构化 unsupported。
func TestHostBasicsUnsupportedAllMissing(t *testing.T) {
	task := newHostBasicsTaskAt(t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "stat"))
	got, err := task.DoCollect(time.Now())
	if err == nil {
		t.Fatalf("expected unsupported error when all sources missing")
	}
	if got != nil {
		t.Fatalf("error path must yield no metrics, got %v", got)
	}
	if !strings.Contains(err.Error(), "host_basics unsupported") {
		t.Fatalf("error must be structured unsupported, got %q", err.Error())
	}
}

// TestHostBasicsStatScalarOnly /proc/stat 里 cpu/intr 等非标量行不产出
// （本 collector 只取 procs_running/procs_blocked/processes 标量）。
func TestHostBasicsStatScalarOnly(t *testing.T) {
	fsDir, kernelDir, statPath := fixtureHostBasicsDirs(t)
	got, err := newHostBasicsTaskAt(fsDir, kernelDir, statPath).DoCollect(time.Now())
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	for _, m := range got {
		if strings.Contains(m.Name, "cpu") || strings.Contains(m.Name, "intr") {
			t.Fatalf("non-scalar leaked into host_basics: %s", m.Name)
		}
	}
}
