package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/policy"
	"github.com/tuxbuddy/manage-agent/internal/taskrunner"
)

// newHotTestApplier 造一个带默认配置的应用器与运行时状态。
func newHotTestApplier(t *testing.T) (*config.Applier, *config.Runtime, *taskrunner.WorkDirCleaner) {
	t.Helper()
	base := config.DefaultConfig()
	rt := config.NewRuntime(base)
	cleaner := taskrunner.NewWorkDirCleaner(t.TempDir(), time.Hour, time.Minute, logx.Nop())
	a := config.NewApplier(filepath.Join(t.TempDir(), "config.yaml"), base)
	return a, rt, cleaner
}

// TestRegisterHotConfigFields 覆盖「登记的字段名与差异路径一致」。
//
// 名字对不上时 config.Applier 不会报错，只会把该字段静默归入「待重启」清单——
// 那样热生效就是假的。这条用例逐个字段验证：改该字段 → APPLIED，且它出现在
// applied_fields 里。
func TestRegisterHotConfigFields(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{"log.level", "log:\n  level: debug\n", "log.level"},
		{"heartbeat_interval_sec", "heartbeat_interval_sec: 30\n", "heartbeat_interval_sec"},
		{"taskrunner.workdir_ttl_sec", "taskrunner:\n  workdir_ttl_sec: 3600\n", "taskrunner.workdir_ttl_sec"},
		{"taskrunner.workdir_cleanup_interval_sec", "taskrunner:\n  workdir_cleanup_interval_sec: 300\n", "taskrunner.workdir_cleanup_interval_sec"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, rt, cleaner := newHotTestApplier(t)
			registerHotConfigFields(a, logx.Nop(), rt, cleaner, nil)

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

// TestRegisterHotConfigFields_UnregisteredNeedsRestart 确认未登记的字段
// 一律落到「待重启」清单，而不是被悄悄当成已生效。
func TestRegisterHotConfigFields_UnregisteredNeedsRestart(t *testing.T) {
	a, rt, cleaner := newHotTestApplier(t)
	registerHotConfigFields(a, logx.Nop(), rt, cleaner, nil)

	// gateway_addrs（旧 TCP 网关）字段已随兼容面下线移除（#124）；
	// 改用同样未登记热更的 data_dir 验证「未登记 → 待重启」语义。
	res := a.Apply([]byte("data_dir: /tmp/agent-data-new\n"))
	if res.Status != config.ApplyStatusPendingRestart {
		t.Fatalf("status = %s, want PENDING_RESTART", res.Status)
	}
	found := false
	for _, f := range res.PendingRestartFields {
		if strings.Contains(f, "data_dir") {
			found = true
		}
	}
	if !found {
		t.Fatalf("pending_restart_fields = %v, want containing data_dir", res.PendingRestartFields)
	}
}

// TestRegisterHotConfigFields_AppliesRuntimeValues 确认热生效真的改到了运行态。
func TestRegisterHotConfigFields_AppliesRuntimeValues(t *testing.T) {
	a, rt, cleaner := newHotTestApplier(t)
	registerHotConfigFields(a, logx.Nop(), rt, cleaner, nil)

	res := a.Apply([]byte("heartbeat_interval_sec: 7\ntaskrunner:\n  workdir_ttl_sec: 120\n  workdir_cleanup_interval_sec: 60\n"))
	if res.Status != config.ApplyStatusApplied {
		t.Fatalf("status = %s, want APPLIED (pending=%v reason=%q)",
			res.Status, res.PendingRestartFields, res.Reason)
	}
	if got := rt.HeartbeatInterval(); got != 7*time.Second {
		t.Fatalf("heartbeat interval = %v, want 7s", got)
	}
	if got := cleaner.TTL(); got != 120*time.Second {
		t.Fatalf("workdir ttl = %v, want 120s", got)
	}
	if got := cleaner.Interval(); got != 60*time.Second {
		t.Fatalf("workdir interval = %v, want 60s", got)
	}
}

// TestRegisterHotConfigFields_PolicyHotReload 验证 policy.* 字段热生效：
// 合法策略即时生效，非法策略被整次拒绝并保留旧策略（issue #29 fail closed）。
func TestRegisterHotConfigFields_PolicyHotReload(t *testing.T) {
	a, rt, cleaner := newHotTestApplier(t)
	pol := policy.New(config.PolicyConfig{Enable: false}, logx.Nop())
	registerHotConfigFields(a, logx.Nop(), rt, cleaner, pol)

	// 初始放行一切。
	if d := pol.CheckCommand("shutdown -h now"); !d.Allowed {
		t.Fatalf("baseline must allow: %+v", d)
	}

	// 合法策略热生效。
	res := a.Apply([]byte("policy:\n  enable: true\n  deny_commands:\n    - \"shutdown*\"\n"))
	if res.Status != config.ApplyStatusApplied {
		t.Fatalf("status = %s (pending=%v reason=%q)", res.Status, res.PendingRestartFields, res.Reason)
	}
	if d := pol.CheckCommand("shutdown -h now"); d.Allowed || d.Reason != policy.ReasonCommandDenied {
		t.Fatalf("hot policy not enforced: %+v", d)
	}
	if d := pol.CheckCommand("df -h"); !d.Allowed {
		t.Fatalf("unrelated command denied: %+v", d)
	}

	// 非法策略：整次下发 REJECTED，旧策略保持生效。
	res = a.Apply([]byte("policy:\n  enable: true\n  deny_commands:\n    - \"[broken\"\n"))
	if res.Status != config.ApplyStatusRejected {
		t.Fatalf("status = %s, want REJECTED", res.Status)
	}
	if d := pol.CheckCommand("shutdown -h now"); d.Allowed || d.Reason != policy.ReasonCommandDenied {
		t.Fatalf("previous policy not retained after rejected push: %+v", d)
	}

	// 关闭策略的合法下发生效。
	res = a.Apply([]byte("policy:\n  enable: false\n"))
	if res.Status != config.ApplyStatusApplied {
		t.Fatalf("status = %s, want APPLIED", res.Status)
	}
	if d := pol.CheckCommand("shutdown -h now"); !d.Allowed {
		t.Fatalf("policy disable not honored: %+v", d)
	}
}
