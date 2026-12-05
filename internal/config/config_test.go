// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAgentDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if len(cfg.GatewayAddrs) == 0 {
		t.Error("GatewayAddrs should not be empty")
	}
	if cfg.HeartbeatInterval != 60 {
		t.Errorf("HeartbeatInterval = %d, want 60", cfg.HeartbeatInterval)
	}
	if cfg.CGroup.CPUPercent != 50 {
		t.Errorf("CPUPercent = %d, want 50", cfg.CGroup.CPUPercent)
	}
}

func TestAgentLoadConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
gateway_addrs:
  - "203.0.113.1:8989"
  - "203.0.113.2:8989"
heartbeat_interval_sec: 30
data_dir: /tmp/test
cgroup:
  enabled: true
  cpu_percent: 25
  memory_mb: 128
log:
  level: debug
`
	os.WriteFile(path, []byte(content), 0644)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.GatewayAddrs) != 2 {
		t.Errorf("GatewayAddrs count = %d, want 2", len(cfg.GatewayAddrs))
	}
	if cfg.HeartbeatInterval != 30 {
		t.Errorf("HeartbeatInterval = %d, want 30", cfg.HeartbeatInterval)
	}
	if !cfg.CGroup.Enabled {
		t.Error("CGroup.Enabled should be true")
	}
	if cfg.CGroup.CPUPercent != 25 {
		t.Errorf("CPUPercent = %d, want 25", cfg.CGroup.CPUPercent)
	}
}

// TestAgentLoadConfig_Fingerprint 验证 YAML 中 `fingerprint.prefer_iface`
// 能被正确反序列化到 Config.Fingerprint.PreferIface。
func TestAgentLoadConfig_Fingerprint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
gateway_addrs:
  - "203.0.113.1:8989"
fingerprint:
  prefer_iface: "eth1"
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Fingerprint.PreferIface != "eth1" {
		t.Errorf("Fingerprint.PreferIface = %q, want %q",
			cfg.Fingerprint.PreferIface, "eth1")
	}
}

// TestAgentDefaultConfig_FingerprintZero 验证 DefaultConfig 中 Fingerprint
// 保持零值（空字符串表示"无偏好网卡"）。
func TestAgentDefaultConfig_FingerprintZero(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Fingerprint.PreferIface != "" {
		t.Errorf("default Fingerprint.PreferIface = %q, want empty",
			cfg.Fingerprint.PreferIface)
	}
}

// TestAgentLoadConfig_Taskrunner 验证 YAML 中 `taskrunner.*` 字段能被
// 正确反序列化到 Config.Taskrunner，main.go 据此装配 WorkDirCleaner。
func TestAgentLoadConfig_Taskrunner(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
gateway_addrs:
  - "203.0.113.1:8989"
taskrunner:
  workdir_ttl_sec: 3600
  workdir_cleanup_interval_sec: 600
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Taskrunner.WorkDirTTLSec != 3600 {
		t.Errorf("Taskrunner.WorkDirTTLSec = %d, want 3600",
			cfg.Taskrunner.WorkDirTTLSec)
	}
	if cfg.Taskrunner.WorkDirCleanupIntervalSec != 600 {
		t.Errorf("Taskrunner.WorkDirCleanupIntervalSec = %d, want 600",
			cfg.Taskrunner.WorkDirCleanupIntervalSec)
	}
}

// TestAgentDefaultConfig_TaskrunnerZero 验证 DefaultConfig 中 Taskrunner
// 保持零值；零值会在 NewWorkDirCleaner 内部回退到 ttl=24h、interval=ttl/4。
func TestAgentDefaultConfig_TaskrunnerZero(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Taskrunner.WorkDirTTLSec != 0 {
		t.Errorf("default Taskrunner.WorkDirTTLSec = %d, want 0",
			cfg.Taskrunner.WorkDirTTLSec)
	}
	if cfg.Taskrunner.WorkDirCleanupIntervalSec != 0 {
		t.Errorf("default Taskrunner.WorkDirCleanupIntervalSec = %d, want 0",
			cfg.Taskrunner.WorkDirCleanupIntervalSec)
	}
}
