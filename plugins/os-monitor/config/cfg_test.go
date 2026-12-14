package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTempYAML(t *testing.T, name, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write temp yaml: %v", err)
	}
	return path
}

func TestNewAppConfig_FullConfig(t *testing.T) {
	yaml := `app:
  tick_interval: 5
  push_interval: 30
  log_level: debug
cpu:
  usage:
    interval: 10
  loadavg:
    interval: 20
mem:
  usage:
    interval: 15
net:
  flow:
    interval: 25
disk:
  usage:
    interval: 60
  util:
    interval: 8
`
	path := writeTempYAML(t, "full.yaml", yaml)
	cfg, err := NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if cfg.App.TickInterval != 5 {
		t.Errorf("TickInterval = %d, want 5", cfg.App.TickInterval)
	}
	if cfg.App.PushInterval != 30 {
		t.Errorf("PushInterval = %d, want 30", cfg.App.PushInterval)
	}
	if cfg.App.LogLevel != "debug" {
		t.Errorf("LogLevel = %q, want debug", cfg.App.LogLevel)
	}
	if cfg.Cpu.Usage.Interval != 10 || cfg.Cpu.LoadAvg.Interval != 20 {
		t.Errorf("Cpu intervals mismatch: %+v", cfg.Cpu)
	}
	if cfg.Mem.Usage.Interval != 15 {
		t.Errorf("Mem.Usage.Interval = %d, want 15", cfg.Mem.Usage.Interval)
	}
	if cfg.Net.Flow.Interval != 25 {
		t.Errorf("Net.Flow.Interval = %d, want 25", cfg.Net.Flow.Interval)
	}
	if cfg.Disk.Usage.Interval != 60 || cfg.Disk.Util.Interval != 8 {
		t.Errorf("Disk intervals mismatch: %+v", cfg.Disk)
	}
	// 容器维度（manage-agent#69）：本用例未写 container 段 → interval 补
	// 缺省 60，上限字段保持 0（由采集包补包内默认）。
	if cfg.Container.Interval != 60 {
		t.Errorf("default Container.Interval = %d, want 60", cfg.Container.Interval)
	}
	if cfg.Container.TopK != 0 || cfg.Container.MaxGroups != 0 ||
		cfg.Container.MaxDepth != 0 || cfg.Container.MaxIfaces != 0 {
		t.Errorf("Container 上限字段应保持 0: %+v", cfg.Container)
	}
}

func TestNewAppConfig_DefaultsWhenZero(t *testing.T) {
	// 当 tick_interval 与 push_interval 缺失或为 0 时，应填充默认值 10/60
	yaml := `app:
  log_level: info
`
	path := writeTempYAML(t, "defaults.yaml", yaml)
	cfg, err := NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if cfg.App.TickInterval != 10 {
		t.Errorf("default TickInterval = %d, want 10", cfg.App.TickInterval)
	}
	if cfg.App.PushInterval != 60 {
		t.Errorf("default PushInterval = %d, want 60", cfg.App.PushInterval)
	}
	if cfg.App.LogLevel != "info" {
		t.Errorf("LogLevel = %q, want info", cfg.App.LogLevel)
	}
	// 容器维度（manage-agent#69）：interval 缺省 60、负值原样保留（关闭语义）。
	if cfg.Container.Interval != 60 {
		t.Errorf("default Container.Interval = %d, want 60", cfg.Container.Interval)
	}
	// 上限字段缺省保持 0（由采集包补包内默认）。
	if cfg.Container.TopK != 0 || cfg.Container.MaxGroups != 0 ||
		cfg.Container.MaxDepth != 0 || cfg.Container.MaxIfaces != 0 {
		t.Errorf("Container 上限字段应保持 0（包内默认）: %+v", cfg.Container)
	}
}

func TestNewAppConfig_FileNotFound(t *testing.T) {
	_, err := NewAppConfig(filepath.Join(t.TempDir(), "missing.yaml"))
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestNewAppConfig_InvalidYAML(t *testing.T) {
	path := writeTempYAML(t, "bad.yaml", "app: [this is not valid yaml: bad")
	_, err := NewAppConfig(path)
	if err == nil {
		t.Fatal("expected unmarshal error, got nil")
	}
}
