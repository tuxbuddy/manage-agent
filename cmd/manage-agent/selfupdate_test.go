package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/selfupdate"
)

// TestRegisterSelfUpdateHotFields 确认 self_update 段里可热生效的字段
// 真的热生效，而不是被静默归入「待重启」。
func TestRegisterSelfUpdateHotFields(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{"self_update.enabled", "self_update:\n  enabled: true\n", "self_update.enabled"},
		{"self_update.channel", "self_update:\n  channel: beta\n", "self_update.channel"},
		{"self_update.poll_interval_sec", "self_update:\n  poll_interval_sec: 900\n", "self_update.poll_interval_sec"},
		{"self_update.max_version", "self_update:\n  max_version: 0.3.0\n", "self_update.max_version"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := config.NewApplier(filepath.Join(t.TempDir(), "config.yaml"), config.DefaultConfig())
			settings := selfupdate.NewSettings(false, "stable", time.Hour, "")
			registerSelfUpdateHotFields(a, settings, logx.Nop())

			res := a.Apply([]byte(c.yaml))
			if res.Status != config.ApplyStatusApplied {
				t.Fatalf("status = %s, want APPLIED (pending=%v reason=%q)",
					res.Status, res.PendingRestartFields, res.Reason)
			}
			if len(res.AppliedFields) != 1 || res.AppliedFields[0] != c.want {
				t.Fatalf("applied_fields = %v, want [%s]", res.AppliedFields, c.want)
			}
		})
	}
}

// TestRegisterSelfUpdateHotFields_UnregisteredNeedsRestart 确认未登记的字段
// 老实落到「待重启」清单，而不是假装已生效。
func TestRegisterSelfUpdateHotFields_UnregisteredNeedsRestart(t *testing.T) {
	a := config.NewApplier(filepath.Join(t.TempDir(), "config.yaml"), config.DefaultConfig())
	settings := selfupdate.NewSettings(false, "stable", time.Hour, "")
	registerSelfUpdateHotFields(a, settings, logx.Nop())

	res := a.Apply([]byte("self_update:\n  manifest_url: https://dl.example.com/manifest.json\n"))
	if res.Status != config.ApplyStatusPendingRestart {
		t.Fatalf("status = %s, want PENDING_RESTART", res.Status)
	}
	if len(res.PendingRestartFields) != 1 || res.PendingRestartFields[0] != "self_update.manifest_url" {
		t.Fatalf("pending_restart_fields = %v, want [self_update.manifest_url]", res.PendingRestartFields)
	}
}

// TestRegisterSelfUpdateHotFields_AppliesRuntimeValues 确认热生效真的改到运行态。
func TestRegisterSelfUpdateHotFields_AppliesRuntimeValues(t *testing.T) {
	a := config.NewApplier(filepath.Join(t.TempDir(), "config.yaml"), config.DefaultConfig())
	settings := selfupdate.NewSettings(false, "stable", time.Hour, "")
	registerSelfUpdateHotFields(a, settings, logx.Nop())

	res := a.Apply([]byte("self_update:\n  enabled: true\n  channel: beta\n  poll_interval_sec: 900\n  max_version: 0.4.0\n"))
	if res.Status != config.ApplyStatusApplied {
		t.Fatalf("status = %s, want APPLIED (pending=%v reason=%q)",
			res.Status, res.PendingRestartFields, res.Reason)
	}
	view := settings.Snapshot()
	if !view.Enabled {
		t.Fatal("expected enabled to be applied")
	}
	if view.Channel != "beta" {
		t.Fatalf("channel = %q, want beta", view.Channel)
	}
	if view.PollInterval != 900*time.Second {
		t.Fatalf("poll interval = %v, want 900s", view.PollInterval)
	}
	if view.MaxVersion != "0.4.0" {
		t.Fatalf("max version = %q, want 0.4.0", view.MaxVersion)
	}
}

// TestSelfUpdateSelfCheck 覆盖启动自检的三条判据。
func TestSelfUpdateSelfCheck(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DataDir = t.TempDir()

	good := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(good, []byte("data_dir: "+cfg.DataDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := selfUpdateSelfCheck(cfg, good, &selfupdate.Pending{ToVersion: "0.3.0"}); err != nil {
		t.Fatalf("expected healthy, got %v", err)
	}

	// 配置读不出来 → 不健康。
	if err := selfUpdateSelfCheck(cfg, filepath.Join(t.TempDir(), "missing.yaml"), nil); err == nil {
		t.Fatal("expected missing config to fail the self check")
	}

	// 数据目录不可写 → 不健康。
	cfg2 := config.DefaultConfig()
	cfg2.DataDir = filepath.Join(t.TempDir(), "not-a-dir")
	if err := selfUpdateSelfCheck(cfg2, "", nil); err == nil {
		t.Fatal("expected unwritable data dir to fail the self check")
	}
}
