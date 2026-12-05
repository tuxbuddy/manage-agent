package disk

import (
	"strings"
	"testing"

	"github.com/yi-nology/manage-agent/plugins/os-monitor/config"
)

func TestNewDfTask_FieldsFromConfig(t *testing.T) {
	cfg := &config.AppConfig{}
	cfg.Disk.Usage.Interval = 30
	tk := NewDfTask(cfg)
	if tk.GetName() != "disk_df" {
		t.Errorf("name = %q, want disk_df", tk.GetName())
	}
	if tk.Interval != 30 {
		t.Errorf("interval = %d, want 30", tk.Interval)
	}
}

func TestParseDfOutput_NormalLines(t *testing.T) {
	tk := &DfTask{}
	output := strings.Join([]string{
		"Filesystem        1B-blocks       Used  Available Capacity Mounted on",
		"/dev/sda1        1000000000  500000000  500000000      50% /",
		"/dev/sda2        2000000000          0 2000000000       0% /home",
	}, "\n")

	const ts int64 = 1_000_000_000
	metrics, err := tk.parseDfOutput(output, ts)
	if err != nil {
		t.Fatalf("parseDfOutput error: %v", err)
	}
	if len(metrics) != 2 {
		t.Fatalf("len(metrics) = %d, want 2", len(metrics))
	}

	want := map[string]float64{
		"/dev/sda1": 50.0,
		"/dev/sda2": 0.0,
	}
	for _, m := range metrics {
		if m.Name != "disk_usage" {
			t.Errorf("metric name = %q, want disk_usage", m.Name)
		}
		if m.TsNs != uint64(ts) {
			t.Errorf("TsNs = %d, want %d", m.TsNs, ts)
		}
		fs := m.Tags["name"]
		w, ok := want[fs]
		if !ok {
			t.Errorf("unexpected fs %q", fs)
			continue
		}
		if m.NumValue == nil || *m.NumValue != w {
			t.Errorf("fs %s usage = %v, want %v", fs, m.NumValue, w)
		}
	}
}

func TestParseDfOutput_SkipsSpecialFilesystems(t *testing.T) {
	tk := &DfTask{}
	// 仅包含特殊文件系统，应返回错误
	output := strings.Join([]string{
		"Filesystem        1B-blocks       Used  Available Capacity Mounted on",
		"/dev/loop0      100000000   50000000   50000000  50% /snap",
		"tmpfs           200000000   10000000  190000000   5% /run",
		"udev            300000000          0  300000000   0% /dev",
		"devtmpfs        400000000          0  400000000   0% /dev",
	}, "\n")
	metrics, err := tk.parseDfOutput(output, 1)
	if err == nil {
		t.Errorf("expected error when no valid lines, got %d metrics", len(metrics))
	}
	if len(metrics) != 0 {
		t.Errorf("len(metrics) = %d, want 0", len(metrics))
	}
}

func TestParseDfOutput_SkipsMalformedLines(t *testing.T) {
	tk := &DfTask{}
	output := strings.Join([]string{
		"Filesystem        1B-blocks       Used  Available Capacity Mounted on",
		"too few fields",
		"/dev/sda1        notANumber   500000000  500000000  50% /",
		"/dev/sda2        1000000000   notANumber 500000000  50% /home",
		"/dev/sda3        1000000000   500000000  500000000  50% /data",
		"",
	}, "\n")
	metrics, err := tk.parseDfOutput(output, 1)
	if err != nil {
		t.Fatalf("parseDfOutput: %v", err)
	}
	if len(metrics) != 1 {
		t.Fatalf("len = %d, want 1 (only sda3 valid)", len(metrics))
	}
	if metrics[0].Tags["name"] != "/dev/sda3" {
		t.Errorf("got fs %q, want /dev/sda3", metrics[0].Tags["name"])
	}
}

func TestParseDfOutput_TotalBlocksZero(t *testing.T) {
	tk := &DfTask{}
	output := strings.Join([]string{
		"Filesystem        1B-blocks Used Available Capacity Mounted on",
		"/dev/sda1                 0    0         0       0% /weird",
	}, "\n")
	metrics, err := tk.parseDfOutput(output, 0)
	if err != nil {
		t.Fatalf("parseDfOutput: %v", err)
	}
	if len(metrics) != 1 {
		t.Fatalf("len = %d, want 1", len(metrics))
	}
	if *metrics[0].NumValue != 0.0 {
		t.Errorf("zero total blocks should yield 0%% usage, got %v", *metrics[0].NumValue)
	}
}
