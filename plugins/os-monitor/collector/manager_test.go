package collector

import (
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/config"
)

// makeCfg 构造一个所有 Interval 都为 0 的基础配置，再由测试函数按需打开。
func makeCfg() *config.AppConfig {
	return &config.AppConfig{}
}

func TestNewManager_AllDisabled(t *testing.T) {
	cfg := makeCfg()
	mgr := NewManager(cfg)
	if mgr == nil {
		t.Fatal("NewManager returned nil")
	}
	if mgr.cfg != cfg {
		t.Errorf("Manager.cfg not stored correctly")
	}
	if len(mgr.Tasks) != 0 {
		t.Errorf("expected 0 tasks, got %d", len(mgr.Tasks))
	}
}

func TestNewManager_AllEnabled(t *testing.T) {
	cfg := makeCfg()
	cfg.Cpu.LoadAvg.Interval = 1
	cfg.Cpu.Usage.Interval = 1
	cfg.Mem.Usage.Interval = 1
	cfg.Net.Flow.Interval = 1
	cfg.Container.Interval = 1
	cfg.Disk.Usage.Interval = 1
	cfg.Disk.Util.Interval = 1

	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 7 {
		t.Errorf("expected 7 tasks, got %d", len(mgr.Tasks))
	}

	// 每个任务都应有非空名称
	names := map[string]bool{}
	for _, t2 := range mgr.Tasks {
		n := t2.GetName()
		if n == "" {
			t.Errorf("task name should not be empty")
		}
		names[n] = true
	}
	wantNames := []string{
		"load_avg", "cpu_usage", "mem_info",
		"net_flow", "container_metrics",
		"disk_df", "disk_io_util",
	}
	for _, n := range wantNames {
		if !names[n] {
			t.Errorf("missing task %q", n)
		}
	}
}

func TestNewManager_SelectiveEnable(t *testing.T) {
	cfg := makeCfg()
	cfg.Cpu.Usage.Interval = 5
	cfg.Disk.Util.Interval = 10

	mgr := NewManager(cfg)
	if len(mgr.Tasks) != 2 {
		t.Fatalf("expected 2 tasks, got %d", len(mgr.Tasks))
	}
	enabled := map[string]bool{}
	for _, t2 := range mgr.Tasks {
		enabled[t2.GetName()] = true
	}
	if !enabled["cpu_usage"] || !enabled["disk_io_util"] {
		t.Errorf("expected cpu_usage + disk_io_util, got %+v", enabled)
	}
}

func TestManager_Collect_NoTriggeredTasksReturnsNil(t *testing.T) {
	// 没有启用任何任务时，Collect 应返回 nil/空切片
	cfg := makeCfg()
	mgr := NewManager(cfg)
	got := mgr.Collect()
	if len(got) != 0 {
		t.Errorf("Collect with no tasks should return empty, got %d", len(got))
	}
}
