package net

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
)

// hwFixtureDevice 建一个带 device/driver symlink 的网卡夹具。
func hwFixtureDevice(t *testing.T, root, dev, driver string, stats map[string]string) string {
	t.Helper()
	devDir := filepath.Join(root, dev)
	if err := os.MkdirAll(filepath.Join(devDir, "statistics"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(devDir, "device"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/sys/bus/pci/drivers/"+driver, filepath.Join(devDir, "device", "driver")); err != nil {
		t.Fatalf("symlink driver: %v", err)
	}
	for name, val := range stats {
		if err := os.WriteFile(filepath.Join(devDir, "statistics", name), []byte(val+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return devDir
}

// TestHwDrop_MissedErrorsPriority：rx_missed_errors > 0 优先于 rx_dropped。
func TestHwDrop_MissedErrorsPriority(t *testing.T) {
	root := t.TempDir()
	hwFixtureDevice(t, root, "eth0", "mlx5_core", map[string]string{
		"rx_missed_errors": "7",
		"rx_dropped":       "99",
	})
	task := NewHwDropTask(&config.AppConfig{})
	task.SysClassNet = root
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d metrics, want 1", len(got))
	}
	m := got[0]
	if m.Name != MetricHwRxDroppedTotal || *m.NumValue != 7 {
		t.Fatalf("metric = %+v", m)
	}
	if m.Tags["device"] != "eth0" || m.Tags["driver"] != "mlx5_core" {
		t.Fatalf("tags = %+v", m.Tags)
	}
}

// TestHwDrop_FallbackRxDropped：rx_missed_errors 缺失或为 0 → 回退
// rx_dropped（近似口径，help 已注明）。
func TestHwDrop_FallbackRxDropped(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stats map[string]string
		want  float64
	}{
		{"missed missing", map[string]string{"rx_dropped": "11"}, 11},
		{"missed zero", map[string]string{"rx_missed_errors": "0", "rx_dropped": "12"}, 12},
		{"only missed zero", map[string]string{"rx_missed_errors": "0"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			hwFixtureDevice(t, root, "eth0", "i40e", tc.stats)
			task := NewHwDropTask(&config.AppConfig{})
			task.SysClassNet = root
			got, err := task.DoCollect(time.Unix(1700000000, 0))
			if err != nil {
				t.Fatalf("DoCollect: %v", err)
			}
			if len(got) != 1 || *got[0].NumValue != tc.want {
				t.Fatalf("got %+v, want %v", got, tc.want)
			}
		})
	}
}

// TestHwDrop_SkipsLoopbackAndVirtual：lo 与无 device/driver 的虚拟接口
// 不产出；全无可用设备 → structured unsupported 错误。
func TestHwDrop_SkipsLoopbackAndVirtual(t *testing.T) {
	root := t.TempDir()
	hwFixtureDevice(t, root, "lo", "dummy", map[string]string{"rx_dropped": "1"})
	hwFixtureDevice(t, root, "eth0", "ixgbe", map[string]string{"rx_missed_errors": "5"})
	// veth：有 statistics 但没有 device/driver symlink。
	veth := filepath.Join(root, "veth1", "statistics")
	if err := os.MkdirAll(veth, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(veth, "rx_dropped"), []byte("100\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	task := NewHwDropTask(&config.AppConfig{})
	task.SysClassNet = root
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	if len(got) != 1 || got[0].Tags["device"] != "eth0" {
		t.Fatalf("only physical eth0 expected: %+v", got)
	}

	// 空目录 → unsupported。
	task.SysClassNet = t.TempDir()
	if _, err := task.DoCollect(time.Now()); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("empty sysfs err = %v, want unsupported", err)
	}
	// 目录缺失 → unsupported。
	task.SysClassNet = filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := task.DoCollect(time.Now()); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("missing sysfs err = %v, want unsupported", err)
	}
}
