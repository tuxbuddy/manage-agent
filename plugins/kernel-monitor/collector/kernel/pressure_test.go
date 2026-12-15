package kernel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
)

// fixturePSIDir 生成一份 PSI 夹具目录：cpu 只有 some 行（内核不产 full），
// memory/io 两者都有。
func fixturePSIDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write fixture %s: %v", name, err)
		}
	}
	write("cpu", "some avg10=0.10 avg300=1.50 avg_total=1230000.00\n")
	write("memory", "some avg10=0.00 avg300=2.25 avg_total=987654.00\nfull avg10=0.00 avg300=0.75 avg_total=111111.00\n")
	write("io", "some avg10=3.40 avg300=0.20 avg_total=555555.00\nfull avg10=1.10 avg300=0.05 avg_total=22222.00\n")
	return dir
}

func newPressureTaskAt(dir string, spec *matcher.FilterSpec) *PressureTask {
	cfg := &config.AppConfig{}
	cfg.Pressure.Enabled = true
	cfg.Pressure.Interval = 10
	if spec != nil {
		cfg.Filters = map[string]matcher.FilterSpec{"pressure": *spec}
	}
	task := NewPressureTask(cfg)
	task.PressureDir = dir
	return task
}

func metricNames(ms []*agent.Metric) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.Name)
	}
	return out
}

func TestPressureCollectFullSet(t *testing.T) {
	task := newPressureTaskAt(fixturePSIDir(t), nil)
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}

	want := map[string]float64{
		"kernel_monitor.pressure.cpu.some.avg10":        0.10,
		"kernel_monitor.pressure.cpu.some.avg300":       1.50,
		"kernel_monitor.pressure.cpu.some.avg_total":    1230000.00,
		"kernel_monitor.pressure.memory.some.avg10":     0.00,
		"kernel_monitor.pressure.memory.some.avg300":    2.25,
		"kernel_monitor.pressure.memory.some.avg_total": 987654.00,
		"kernel_monitor.pressure.memory.full.avg10":     0.00,
		"kernel_monitor.pressure.memory.full.avg300":    0.75,
		"kernel_monitor.pressure.memory.full.avg_total": 111111.00,
		"kernel_monitor.pressure.io.some.avg10":         3.40,
		"kernel_monitor.pressure.io.some.avg300":        0.20,
		"kernel_monitor.pressure.io.some.avg_total":     555555.00,
		"kernel_monitor.pressure.io.full.avg10":         1.10,
		"kernel_monitor.pressure.io.full.avg300":        0.05,
		"kernel_monitor.pressure.io.full.avg_total":     22222.00,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d metrics, want %d: %v", len(got), len(want), metricNames(got))
	}
	for _, m := range got {
		wantVal, ok := want[m.Name]
		if !ok {
			t.Fatalf("unexpected metric %s", m.Name)
		}
		if m.NumValue == nil || *m.NumValue != wantVal {
			t.Fatalf("%s = %v, want %v", m.Name, m.NumValue, wantVal)
		}
	}
}

func TestPressureCPUFullAbsent(t *testing.T) {
	// cpu 无 full 行——内核不产出，缺席不伪造 0。
	task := newPressureTaskAt(fixturePSIDir(t), nil)
	got, err := task.DoCollect(time.Now())
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	for _, m := range got {
		if m.Name == "kernel_monitor.pressure.cpu.full.avg10" {
			t.Fatalf("cpu.full must be absent (kernel never emits it)")
		}
	}
}

func TestPressureUnsupportedWhenAllMissing(t *testing.T) {
	task := newPressureTaskAt(t.TempDir(), nil) // 空目录：三个文件全缺
	if _, err := task.DoCollect(time.Now()); err == nil {
		t.Fatalf("expected unsupported error when all PSI files missing")
	}
}

func TestPressurePartialMissingKeepsRest(t *testing.T) {
	dir := t.TempDir()
	// 只写 io：cpu/memory 缺（半缺环境）——io 照常产出，整体不报错。
	if err := os.WriteFile(filepath.Join(dir, "io"),
		[]byte("some avg10=1.00 avg300=2.00 avg_total=3.00\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	task := newPressureTaskAt(dir, nil)
	got, err := task.DoCollect(time.Now())
	if err != nil {
		t.Fatalf("partial missing must not error: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d metrics, want 3 (io.some only): %v", len(got), metricNames(got))
	}
}

func TestPressureFilterExcluded(t *testing.T) {
	spec := matcher.FilterSpec{Excluded: []string{"^io\\."}}
	task := newPressureTaskAt(fixturePSIDir(t), &spec)
	got, err := task.DoCollect(time.Now())
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	for _, m := range got {
		if strings.HasPrefix(m.Name, "kernel_monitor.pressure.io.") {
			t.Fatalf("io.* must be excluded, got %s", m.Name)
		}
	}
	if len(got) != 9 { // 15 - io 的 6 项
		t.Fatalf("got %d metrics, want 9: %v", len(got), metricNames(got))
	}
}
