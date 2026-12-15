package kernel

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
)

// fixtureCpufreqDir 生成 cpufreq 夹具：cpu0 全量（cur/max/governor）、
// cpu1 只有 cur（部分文件缺失）、cpu2 无 cpufreq 目录（离线 CPU 跳过）。
func fixtureCpufreqDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	write := func(path, content string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	write(filepath.Join(dir, "cpu0", "cpufreq", "scaling_cur_freq"), "2400000\n")
	write(filepath.Join(dir, "cpu0", "cpufreq", "scaling_max_freq"), "3600000\n")
	write(filepath.Join(dir, "cpu0", "cpufreq", "scaling_governor"), "performance\n")
	write(filepath.Join(dir, "cpu1", "cpufreq", "scaling_cur_freq"), "800000\n")
	write(filepath.Join(dir, "cpu1", "cpufreq", "scaling_max_freq"), "3600000\n")
	return dir
}

func newCpufreqTaskAt(dir string) *CpufreqTask {
	cfg := &config.AppConfig{}
	cfg.Cpufreq.Enabled = true
	cfg.Cpufreq.Interval = 10
	task := NewCpufreqTask(cfg)
	task.SysCpuDir = dir
	return task
}

func TestCpufreqCollect(t *testing.T) {
	task := newCpufreqTaskAt(fixtureCpufreqDir(t))
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	type want struct {
		name string
		cpu  string
		num  float64
		str  string
	}
	wants := []want{
		{"kernel_monitor.cpufreq.scaling_frequency_hz", "0", 2400000000, ""},
		{"kernel_monitor.cpufreq.scaling_frequency_max_hz", "0", 3600000000, ""},
		{"kernel_monitor.cpufreq.scaling_governor", "0", 0, "performance"},
		{"kernel_monitor.cpufreq.scaling_frequency_hz", "1", 800000000, ""},
		{"kernel_monitor.cpufreq.scaling_frequency_max_hz", "1", 3600000000, ""},
	}
	if len(got) != len(wants) {
		t.Fatalf("got %d metrics, want %d", len(got), len(wants))
	}
	byKey := map[string]*float64{}
	byKeyStr := map[string]*string{}
	for _, m := range got {
		cpu := m.Tags["cpu"]
		if _, ok := byKey[m.Name+"@"+cpu]; ok {
			t.Fatalf("duplicate metric %s cpu=%s", m.Name, cpu)
		}
		byKey[m.Name+"@"+cpu] = m.NumValue
		byKeyStr[m.Name+"@"+cpu] = m.StrValue
	}
	for _, w := range wants {
		key := w.name + "@" + w.cpu
		if w.str != "" {
			if byKeyStr[key] == nil || *byKeyStr[key] != w.str {
				t.Fatalf("%s = %v, want %q", key, byKeyStr[key], w.str)
			}
			continue
		}
		if byKey[key] == nil || *byKey[key] != w.num {
			t.Fatalf("%s = %v, want %v (kHz→Hz ×1000)", key, byKey[key], w.num)
		}
	}
}

// TestCpufreqOfflineSkipped 离线 CPU（无 cpufreq 目录）跳过，不伪造 0。
func TestCpufreqOfflineSkipped(t *testing.T) {
	task := newCpufreqTaskAt(fixtureCpufreqDir(t))
	got, err := task.DoCollect(time.Now())
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	for _, m := range got {
		if m.Tags["cpu"] == "2" {
			t.Fatalf("offline cpu2 must be skipped, got %s", m.Name)
		}
	}
}

// TestCpufreqUnsupported 整体无 cpufreq（VM/容器/无调频驱动）→ 结构化
// unsupported 不报错刷屏。
func TestCpufreqUnsupported(t *testing.T) {
	empty := t.TempDir() // 无任何 cpu 目录
	if _, err := newCpufreqTaskAt(empty).DoCollect(time.Now()); err == nil {
		t.Fatalf("expected unsupported error for empty sysfs")
	}
	nodir := filepath.Join(t.TempDir(), "nonexistent")
	if _, err := newCpufreqTaskAt(nodir).DoCollect(time.Now()); err == nil {
		t.Fatalf("expected unsupported error for missing dir")
	}
}

// TestCpufreqNonCPUDirsFiltered intel_pstate / idle_inject 等非 cpuN 目录不产出。
func TestCpufreqNonCPUDirsFiltered(t *testing.T) {
	dir := fixtureCpufreqDir(t)
	for _, name := range []string{"intel_pstate", "cpuidle", "cpufreq"} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got, err := newCpufreqTaskAt(dir).DoCollect(time.Now())
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	for _, m := range got {
		cpu := m.Tags["cpu"]
		if cpu != "0" && cpu != "1" {
			t.Fatalf("unexpected cpu tag %q from non-cpu dir", cpu)
		}
	}
}
