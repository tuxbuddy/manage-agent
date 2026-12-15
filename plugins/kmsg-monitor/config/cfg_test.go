package config

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTempYAML(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.conf.yml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write temp yaml: %v", err)
	}
	return path
}

// TestEnabledDefaults 补齐缺省仅发生在 enabled=true 时（默认关零开销的
// 配置面不变式）。
func TestEnabledDefaults(t *testing.T) {
	cfg, err := NewAppConfig(writeTempYAML(t, `kmsg_rules:
  enabled: true
`))
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if !cfg.KmsgRules.Enabled {
		t.Fatal("enabled 应为 true")
	}
	if cfg.KmsgRules.Interval != DefaultScanInterval {
		t.Errorf("interval = %d, want %d", cfg.KmsgRules.Interval, DefaultScanInterval)
	}
	if cfg.KmsgRules.Lookback != DefaultLookback {
		t.Errorf("lookback = %d, want %d", cfg.KmsgRules.Lookback, DefaultLookback)
	}
	if cfg.KmsgRules.Cooldown != DefaultCooldown {
		t.Errorf("cooldown = %d, want %d", cfg.KmsgRules.Cooldown, DefaultCooldown)
	}
	if cfg.KmsgRules.MaxEvents != DefaultMaxEvents {
		t.Errorf("max_events = %d, want %d", cfg.KmsgRules.MaxEvents, DefaultMaxEvents)
	}
}

// TestDisabledKeepsZeroValues enabled=false（默认）：不补任何缺省，全部
// 保持零值（配合 Worker 侧不注册扫描循环——零开销零序列）。
func TestDisabledKeepsZeroValues(t *testing.T) {
	cfg, err := NewAppConfig(writeTempYAML(t, `app:
  tick_interval: 5
  push_interval: 30
`))
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if cfg.KmsgRules.Enabled {
		t.Fatal("缺省应保持关闭")
	}
	if cfg.KmsgRules.Interval != 0 || cfg.KmsgRules.Lookback != 0 ||
		cfg.KmsgRules.Cooldown != 0 || cfg.KmsgRules.MaxEvents != 0 {
		t.Errorf("关闭时缺省不应生效: %+v", cfg.KmsgRules)
	}
	if cfg.App.TickInterval != 5 || cfg.App.PushInterval != 30 {
		t.Errorf("app 段解析错误: %+v", cfg.App)
	}
}

// TestRuleOverrides 非空 rules 列表整体解析为 overrides（空按内置默认集，
// 由 worker 侧判定）。
func TestRuleOverrides(t *testing.T) {
	cfg, err := NewAppConfig(writeTempYAML(t, `kmsg_rules:
  enabled: true
  interval: 30
  lookback: 120
  cooldown: 60
  max_events: 4
  rules:
    - name: kernel_bug
      pattern: "kernel BUG"
      severity: critical
    - name: site_custom
      pattern: "mydriver: fatal"
      severity: warn
`))
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if len(cfg.KmsgRules.Rules) != 2 {
		t.Fatalf("rules = %+v", cfg.KmsgRules.Rules)
	}
	if cfg.KmsgRules.Rules[0].Name != "kernel_bug" || cfg.KmsgRules.Rules[0].Severity != "critical" {
		t.Errorf("rule[0] = %+v", cfg.KmsgRules.Rules[0])
	}
	if cfg.KmsgRules.Rules[1].Pattern != "mydriver: fatal" {
		t.Errorf("rule[1] = %+v", cfg.KmsgRules.Rules[1])
	}
	if cfg.KmsgRules.Interval != 30 || cfg.KmsgRules.Lookback != 120 ||
		cfg.KmsgRules.Cooldown != 60 || cfg.KmsgRules.MaxEvents != 4 {
		t.Errorf("显式配置被缺省覆盖: %+v", cfg.KmsgRules)
	}
}
