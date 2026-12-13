package plugin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
)

// validExec 写一个可执行脚本并返回路径（Validate 要求 exec_path 存在）。
func validExec(t *testing.T) string {
	t.Helper()
	execPath := filepath.Join(t.TempDir(), "demo.sh")
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write exec: %v", err)
	}
	return execPath
}

// TestPlugin_Validate_SDKVersionMatrix 覆盖 issue #6 验收第一条：
// manifest 声明的 sdk_version 落在 agent 支持范围内才放行；不兼容时
// 校验失败（加载被拒绝且错误明确）；缺省（0）= 旧版插件，保持兼容。
func TestPlugin_Validate_SDKVersionMatrix(t *testing.T) {
	cases := []struct {
		name       string
		sdkVersion int
		wantOK     bool
	}{
		{"absent defaults to legacy compat", 0, true},
		{"current version supported", sdk.SDKVersion, true},
		{"range min supported", sdk.MinSupportedSDKVersion, true},
		{"range max supported", sdk.MaxSupportedSDKVersion, true},
		// 注：0 = 旧版插件缺省兼容路径（absent-field default），显式放行；
		// 范围外的「显式声明」才拒绝。
		{"above range rejected", sdk.MaxSupportedSDKVersion + 1, false},
		{"negative rejected", -1, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &Plugin{Name: "demo", ExecPath: validExec(t), Cron: "*/5 * * * *", Timeout: 60, SDKVersion: c.sdkVersion, log: newTestLogger()}
			err := p.Validate()
			if c.wantOK && err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
			if !c.wantOK {
				if err == nil {
					t.Fatal("Validate() = nil, want incompatible-sdk error")
				}
				for _, want := range []string{"sdk_version", "not supported"} {
					if !contains(err.Error(), want) {
						t.Errorf("error %q missing %q", err.Error(), want)
					}
				}
			}
		})
	}
}

// TestPlugin_Validate_CapabilitiesRiskLevel 能力声明的 risk_level 必须是
// 已知级别；未知级别拒绝加载。
func TestPlugin_Validate_CapabilitiesRiskLevel(t *testing.T) {
	cases := []struct {
		level  string
		wantOK bool
	}{
		{"", true},
		{sdk.RiskLevelLow, true},
		{sdk.RiskLevelMedium, true},
		{sdk.RiskLevelHigh, true},
		{"extreme", false},
		{"HIGH", false},
	}
	for _, c := range cases {
		t.Run("risk_level="+c.level, func(t *testing.T) {
			p := &Plugin{
				Name: "demo", ExecPath: validExec(t), Cron: "*/5 * * * *", Timeout: 60,
				Capabilities: &sdk.Capabilities{RiskLevel: c.level},
				log:          newTestLogger(),
			}
			err := p.Validate()
			if c.wantOK != (err == nil) {
				t.Fatalf("Validate() = %v, wantOK=%v", err, c.wantOK)
			}
		})
	}
}

// TestPlugin_ManifestCapabilityBlockIssueExample 用 issue #6 里的示例
// capability 块做清单往返：yaml 解码后各字段齐全（能力模型与示例一致）。
func TestPlugin_ManifestCapabilityBlockIssueExample(t *testing.T) {
	content := `name: system-monitor
version: v2.0.0
cron: "*/5 * * * *"
exec_path: ` + validExec(t) + `
timeout: 60
enable: false
sdk_version: 1
capabilities:
  name: linux.process.signal
  version: v1
  provider: system-monitor
  risk_level: high
  read_only: false
  approval_required: true
  requirements:
    os: linux
    privileges: [CAP_KILL]
    kernel_features: [BPF]
  supports:
    dry_run: true
    idempotency: false
    verification: true
`
	dir := t.TempDir()
	confPath := filepath.Join(dir, "system-monitor.yaml")
	if err := os.WriteFile(confPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	cfg := &config.Config{PluginsConfDir: dir}
	mgr, err := NewPluginManager(cfg, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	p := mgr.AllPlugins["system-monitor"]
	if p == nil {
		t.Fatal("manifest with capability block should load (enable=false but registered)")
	}
	if p.SDKVersion != 1 {
		t.Errorf("SDKVersion = %d, want 1", p.SDKVersion)
	}
	cap := p.Capabilities
	if cap == nil {
		t.Fatal("capabilities missing")
	}
	if cap.Name != "linux.process.signal" || cap.Version != "v1" || cap.Provider != "system-monitor" {
		t.Errorf("capability identity = %+v", cap)
	}
	if cap.RiskLevel != sdk.RiskLevelHigh || cap.ReadOnly || !cap.ApprovalRequired {
		t.Errorf("capability risk flags = %+v", cap)
	}
	if cap.Requirements.OS != "linux" ||
		len(cap.Requirements.Privileges) != 1 || cap.Requirements.Privileges[0] != "CAP_KILL" ||
		len(cap.Requirements.KernelFeatures) != 1 || cap.Requirements.KernelFeatures[0] != "BPF" {
		t.Errorf("requirements = %+v", cap.Requirements)
	}
	if !cap.Supports.DryRun || cap.Supports.Idempotency || !cap.Supports.Verification {
		t.Errorf("supports = %+v", cap.Supports)
	}

	// Status 快照要带出能力与 SDK 版本（供控制面发现）。
	snap := mgr.Snapshot()
	var found *Status
	for i := range snap {
		if snap[i].Name == "system-monitor" {
			found = &snap[i]
		}
	}
	if found == nil {
		t.Fatal("plugin missing from snapshot")
	}
	if found.SDKVersion != 1 || found.Capabilities == nil || found.Capabilities.RiskLevel != sdk.RiskLevelHigh {
		t.Errorf("status sdk fields = %+v", found)
	}
}

// TestNewPluginManager_RejectsIncompatibleSDK 覆盖 issue #6 验收第一条的
// 管理器路径：sdk_version 不兼容的 manifest 加载被拒绝（不进入 AllPlugins），
// 且不影响其他插件加载。
func TestNewPluginManager_RejectsIncompatibleSDK(t *testing.T) {
	confDir := t.TempDir()
	execPath := validExec(t)

	bad := `name: bad
cron: "*/5 * * * *"
exec_path: ` + execPath + `
timeout: 60
enable: true
sdk_version: 99
`
	good := `name: good
cron: "*/5 * * * *"
exec_path: ` + execPath + `
timeout: 60
enable: true
sdk_version: 1
`
	if err := os.WriteFile(filepath.Join(confDir, "bad.yaml"), []byte(bad), 0o644); err != nil {
		t.Fatalf("write bad yaml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "good.yaml"), []byte(good), 0o644); err != nil {
		t.Fatalf("write good yaml: %v", err)
	}

	cfg := &config.Config{PluginsConfDir: confDir}
	mgr, err := NewPluginManager(cfg, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	if mgr.AllPlugins["bad"] != nil {
		t.Error("incompatible plugin must be rejected at load")
	}
	if mgr.AllPlugins["good"] == nil {
		t.Error("compatible plugin should still load after incompatible one")
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		(func() bool {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		})())
}
