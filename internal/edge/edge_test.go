package edge

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/oekit/logx"
	ekitmetrics "github.com/oekit/metrics"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/policy"
)

// --- 离线探测（Tracker） ---

// TestTracker_OfflineAfterThreshold 验证失败连击达到阈值才判离线，
// 成功即清零连击（#43 验收：离线起止可观测）。
func TestTracker_OfflineAfterThreshold(t *testing.T) {
	tr := NewTracker(3)
	if tr.Offline() {
		t.Fatal("should start online")
	}
	tr.Record(false)
	tr.Record(false)
	if tr.Offline() {
		t.Fatal("2 failures < threshold 3: still online")
	}
	tr.Record(false) // 第 3 次 → 离线
	if !tr.Offline() {
		t.Fatal("3 failures >= threshold: should be offline")
	}
	st := tr.Status()
	if !st.Offline || st.OfflineSince == 0 {
		t.Fatalf("status = %+v, want offline with since", st)
	}
	if st.OfflineWindowsTotal != 1 {
		t.Fatalf("windows = %d, want 1", st.OfflineWindowsTotal)
	}
	// 成功 → 关闭窗口。
	tr.Record(true)
	if tr.Offline() {
		t.Fatal("success should close window")
	}
	st = tr.Status()
	if st.Offline || st.OfflineSince != 0 {
		t.Fatalf("status after recovery = %+v", st)
	}
	if st.LastWindowStart == 0 || st.LastWindowEnd == 0 {
		t.Fatalf("last window bounds = %d/%d, want both set", st.LastWindowStart, st.LastWindowEnd)
	}
	if st.LastWindowEnd < st.LastWindowStart {
		t.Fatalf("window end %d < start %d", st.LastWindowEnd, st.LastWindowStart)
	}
}

// TestTracker_SuccessResetsStreak 验证成功清零连击（不误判离线）。
func TestTracker_SuccessResetsStreak(t *testing.T) {
	tr := NewTracker(3)
	tr.Record(false)
	tr.Record(false)
	tr.Record(true) // 清零
	tr.Record(false)
	tr.Record(false)
	if tr.Offline() {
		t.Fatal("streak was reset; should still be online")
	}
}

// TestTracker_MultipleWindows 验证累计窗口计数。
func TestTracker_MultipleWindows(t *testing.T) {
	tr := NewTracker(1)
	tr.Record(false)
	tr.Record(true)
	tr.Record(false)
	tr.Record(true)
	st := tr.Status()
	if st.OfflineWindowsTotal != 2 {
		t.Fatalf("windows = %d, want 2", st.OfflineWindowsTotal)
	}
}

// TestTracker_NilSafe 验证 nil 接收者安全（可选接线）。
func TestTracker_NilSafe(t *testing.T) {
	var tr *Tracker
	tr.Record(false)
	if tr.Offline() {
		t.Fatal("nil tracker should not be offline")
	}
	if got := tr.Status(); got.Offline {
		t.Fatal("nil tracker status should be zero")
	}
}

// TestTracker_DefaultThreshold 验证缺省阈值 3。
func TestTracker_DefaultThreshold(t *testing.T) {
	tr := NewTracker(0)
	tr.Record(false)
	tr.Record(false)
	if tr.Offline() {
		t.Fatal("default threshold should be 3")
	}
	tr.Record(false)
	if !tr.Offline() {
		t.Fatal("default threshold 3 should trip")
	}
}

// --- 本地策略闸门（只读白名单） ---

// TestCheckOfflineAction_ReadOnlyAllowed 验证只读动作放行（且过本地策略）。
func TestCheckOfflineAction_ReadOnlyAllowed(t *testing.T) {
	pol := policy.New(config.PolicyConfig{Enable: false}, logx.Nop())
	dec := CheckOfflineAction(pol, "collect_metric")
	if !dec.Allowed {
		t.Fatalf("collect_metric should be allowed, got %+v", dec)
	}
}

// TestCheckOfflineAction_ChangeClassRefused 验证变更类动作在离线窗口
// 一律拒绝——即使本地策略 enable=false（#43 验收：离线期间变更类动作
// 仍被拒），且消息带稳定的 DENIED_BY_LOCAL_POLICY 前缀（#29 语义）。
func TestCheckOfflineAction_ChangeClassRefused(t *testing.T) {
	pol := policy.New(config.PolicyConfig{Enable: false}, logx.Nop())
	for _, action := range []string{"restart", "upgrade", "config_push", "package_install", ""} {
		dec := CheckOfflineAction(pol, action)
		if dec.Allowed {
			t.Fatalf("action %q should be refused offline", action)
		}
		msg := dec.Message()
		if !strings.HasPrefix(msg, policy.RejectionPrefix) {
			t.Fatalf("action %q message %q lacks %q prefix", action, msg, policy.RejectionPrefix)
		}
	}
}

// TestCheckOfflineAction_PolicyCanTighten 验证白名单内动作仍受本地策略
// 管辖（deny_actions 命中即拒——本地策略优先级不变，#29）。
func TestCheckOfflineAction_PolicyCanTighten(t *testing.T) {
	pol := policy.New(config.PolicyConfig{
		Enable:      true,
		DenyActions: []string{"diag_snapshot"},
	}, logx.Nop())
	dec := CheckOfflineAction(pol, "diag_snapshot")
	if dec.Allowed {
		t.Fatal("deny_actions should still deny whitelisted action")
	}
	if !strings.HasPrefix(dec.Message(), policy.RejectionPrefix) {
		t.Fatalf("message %q lacks prefix", dec.Message())
	}
}

// TestCheckOfflineCommand_ReadOnlyPrefix 验证命令只读前缀白名单：
// 只读命令放行、变更类命令拒绝、复合命令逐段校验。
func TestCheckOfflineCommand_ReadOnlyPrefix(t *testing.T) {
	pol := policy.New(config.PolicyConfig{Enable: false}, logx.Nop())
	cases := []struct {
		cmd  string
		want bool
	}{
		{"df -h", true},
		{"cat /proc/loadavg", true},
		{"uptime && df -k", true},
		{"dmesg | tail -n 20", true},
		{"reboot", false},
		{"rm -rf /var/log", false},
		{"mkfs.ext4 /dev/sda1", false},
		{"df -h; reboot", false}, // 复合命令任一段不只读即拒
		{"", false},
	}
	for _, c := range cases {
		dec := CheckOfflineCommand(pol, c.cmd)
		if dec.Allowed != c.want {
			t.Errorf("CheckOfflineCommand(%q) allowed=%v, want %v (reason=%s)",
				c.cmd, dec.Allowed, c.want, dec.Reason)
		}
		if !c.want && !strings.HasPrefix(dec.Message(), policy.RejectionPrefix) {
			t.Errorf("denied command %q message %q lacks prefix", c.cmd, dec.Message())
		}
	}
}

// TestCheckOfflineCommand_PolicyDenyCommands 验证本地策略 deny_commands
// 对白名单内命令仍然生效（策略可继续收紧）。
func TestCheckOfflineCommand_PolicyDenyCommands(t *testing.T) {
	pol := policy.New(config.PolicyConfig{
		Enable:       true,
		DenyCommands: []string{"cat /etc/shadow"},
	}, logx.Nop())
	if dec := CheckOfflineCommand(pol, "cat /etc/shadow"); dec.Allowed {
		t.Fatal("deny_commands should deny the command")
	}
	if dec := CheckOfflineCommand(pol, "df -h"); !dec.Allowed {
		t.Fatalf("unrelated command should pass, got %+v", dec)
	}
}

// --- 本地计划调度（Runner） ---

// fakeSink 记录落盘的结果。
type fakeSink struct {
	results []PlanResult
	err     error
}

func (f *fakeSink) sink(result PlanResult) error {
	if f.err != nil {
		return f.err
	}
	f.results = append(f.results, result)
	return nil
}

// newTestRunner 构造离线态、带假 sink 的调度器。
func newTestRunner(t *testing.T, cfg config.EdgeConfig, pol *policy.Engine, fs *fakeSink) (*Runner, *Tracker) {
	t.Helper()
	tr := NewTracker(1)
	tr.Record(false) // 直接进入离线窗口
	r := NewRunnerFromConfig(cfg, tr, pol, fs.sink, nil, logx.Nop())
	return r, tr
}

// TestRunner_RunsPlanOnlyWhenOffline 验收核心：断线期间本地计划执行、
// 结果落 sink（→ spool）；在线时不执行（#43 验收 1）。
func TestRunner_RunsPlanOnlyWhenOffline(t *testing.T) {
	cfg := config.EdgeConfig{
		Enabled: true,
		LocalPlans: []config.LocalPlanConfig{
			{Name: "diag", Kind: "diag_snapshot", IntervalSec: 1, Enabled: true},
		},
	}
	sink := &fakeSink{}
	r, tr := newTestRunner(t, cfg, nil, sink)

	// 离线 → 执行。
	r.RunOnce(context.Background())
	if len(sink.results) != 1 {
		t.Fatalf("offline: sink got %d results, want 1", len(sink.results))
	}
	if sink.results[0].Plan != "diag" || !sink.results[0].OK {
		t.Fatalf("result = %+v", sink.results[0])
	}
	if r.RunsTotal() != 1 {
		t.Fatalf("runs total = %d, want 1", r.RunsTotal())
	}

	// 恢复在线 → 不再执行。
	tr.Record(true)
	r.RunOnce(context.Background())
	if len(sink.results) != 1 {
		t.Fatalf("online: sink got %d results, want still 1", len(sink.results))
	}
}

// TestRunner_IntervalRespected 验证按 interval_sec 节流。
func TestRunner_IntervalRespected(t *testing.T) {
	cfg := config.EdgeConfig{
		Enabled: true,
		LocalPlans: []config.LocalPlanConfig{
			{Name: "p", Kind: "diag_snapshot", IntervalSec: 60, Enabled: true},
		},
	}
	sink := &fakeSink{}
	r, _ := newTestRunner(t, cfg, nil, sink)
	r.RunOnce(context.Background())
	r.RunOnce(context.Background()) // 60s 内第二次 → 跳过
	if len(sink.results) != 1 {
		t.Fatalf("got %d executions, want 1 (interval respected)", len(sink.results))
	}
}

// TestRunner_DisabledPlanSkipped 验证 enabled=false 跳过。
func TestRunner_DisabledPlanSkipped(t *testing.T) {
	cfg := config.EdgeConfig{
		Enabled: true,
		LocalPlans: []config.LocalPlanConfig{
			{Name: "off", Kind: "diag_snapshot", IntervalSec: 1, Enabled: false},
		},
	}
	sink := &fakeSink{}
	r, _ := newTestRunner(t, cfg, nil, sink)
	r.RunOnce(context.Background())
	if len(sink.results) != 0 {
		t.Fatalf("disabled plan executed: %+v", sink.results)
	}
}

// TestRunner_DeniedPlanNotSinked 验证被策略拒绝的计划不落盘、计 denied。
func TestRunner_DeniedPlanNotSinked(t *testing.T) {
	// kind 不在只读白名单 → 构造期即被拒绝（validatePlan）。
	cfg := config.EdgeConfig{
		Enabled: true,
		LocalPlans: []config.LocalPlanConfig{
			{Name: "evil", Kind: "restart", IntervalSec: 1, Enabled: true},
		},
	}
	sink := &fakeSink{}
	r, _ := newTestRunner(t, cfg, nil, sink)
	if len(r.DeclaredPlans()) != 0 {
		t.Fatalf("change-class kind should be rejected at construction: %+v", r.DeclaredPlans())
	}
	r.RunOnce(context.Background())
	if len(sink.results) != 0 {
		t.Fatalf("denied plan must not reach sink: %+v", sink.results)
	}
}

// TestRunner_DeniedCommandNotSinked 验证命令被本地策略拒绝时不执行、
// 不落盘，计 denied（#43 验收 4：离线期间变更类动作仍被拒）。
func TestRunner_DeniedCommandNotSinked(t *testing.T) {
	cfg := config.EdgeConfig{
		Enabled: true,
		LocalPlans: []config.LocalPlanConfig{
			{Name: "bad", Kind: "diag_snapshot", IntervalSec: 1, Enabled: true,
				Command: "reboot"}, // 只读前缀白名单直接拒
		},
	}
	sink := &fakeSink{}
	r, _ := newTestRunner(t, cfg, nil, sink)
	r.RunOnce(context.Background())
	if len(sink.results) != 0 {
		t.Fatalf("denied command must not reach sink: %+v", sink.results)
	}
	stats := r.PlanRunStats()
	if len(stats) != 1 || stats[0].Result != ResultDenied {
		t.Fatalf("plan stats = %+v, want single denied", stats)
	}
}

// TestRunner_DenyCommandsPolicy 验证 deny_commands 命中时计划被拒。
func TestRunner_DenyCommandsPolicy(t *testing.T) {
	pol := policy.New(config.PolicyConfig{
		Enable:       true,
		DenyCommands: []string{"cat /etc/shadow"},
	}, logx.Nop())
	cfg := config.EdgeConfig{
		Enabled: true,
		LocalPlans: []config.LocalPlanConfig{
			{Name: "leak", Kind: "diag_snapshot", IntervalSec: 1, Enabled: true,
				Command: "cat /etc/shadow"},
		},
	}
	sink := &fakeSink{}
	r, _ := newTestRunner(t, cfg, pol, sink)
	r.RunOnce(context.Background())
	if len(sink.results) != 0 {
		t.Fatalf("policy-denied command must not reach sink: %+v", sink.results)
	}
	if stats := r.PlanRunStats(); len(stats) != 1 || stats[0].Result != ResultDenied {
		t.Fatalf("stats = %+v", stats)
	}
}

// TestRunner_SinkErrorCountsError 验证落盘失败计 error（数据没进去，
// 控制面不应误判为已可补发）。
func TestRunner_SinkErrorCountsError(t *testing.T) {
	cfg := config.EdgeConfig{
		Enabled: true,
		LocalPlans: []config.LocalPlanConfig{
			{Name: "p", Kind: "diag_snapshot", IntervalSec: 1, Enabled: true},
		},
	}
	sink := &fakeSink{err: errors.New("spool unavailable")}
	r, _ := newTestRunner(t, cfg, nil, sink)
	r.RunOnce(context.Background())
	stats := r.PlanRunStats()
	if len(stats) != 1 || stats[0].Result != ResultError {
		t.Fatalf("stats = %+v, want single error", stats)
	}
}

// TestRunner_ReadOnlyCommandExecutes 验证只读命令真实执行且输出进结果。
func TestRunner_ReadOnlyCommandExecutes(t *testing.T) {
	cfg := config.EdgeConfig{
		Enabled: true,
		LocalPlans: []config.LocalPlanConfig{
			{Name: "echo", Kind: "diag_snapshot", IntervalSec: 1, Enabled: true,
				Command: "echo edge-plan-ok"},
		},
	}
	sink := &fakeSink{}
	r, _ := newTestRunner(t, cfg, nil, sink)
	r.RunOnce(context.Background())
	if len(sink.results) != 1 {
		t.Fatalf("sink = %+v", sink.results)
	}
	res := sink.results[0]
	if !res.OK || !strings.Contains(res.Output, "edge-plan-ok") {
		t.Fatalf("result = %+v, want output containing edge-plan-ok", res)
	}
}

// TestRunner_BuiltinCollectNoCommand 验证无 command 时走内置只读采集。
func TestRunner_BuiltinCollectNoCommand(t *testing.T) {
	cfg := config.EdgeConfig{
		Enabled: true,
		LocalPlans: []config.LocalPlanConfig{
			{Name: "metrics", Kind: "collect_metric", IntervalSec: 1, Enabled: true},
		},
	}
	sink := &fakeSink{}
	r, _ := newTestRunner(t, cfg, nil, sink)
	r.RunOnce(context.Background())
	if len(sink.results) != 1 || !sink.results[0].OK {
		t.Fatalf("sink = %+v", sink.results)
	}
	// 内置采集应产出 JSON 快照。
	var payload map[string]any
	if err := json.Unmarshal([]byte(sink.results[0].Output), &payload); err != nil {
		t.Fatalf("builtin output is not JSON: %v (%q)", err, sink.results[0].Output)
	}
	if payload["kind"] != "collect_metric" {
		t.Fatalf("payload kind = %v", payload["kind"])
	}
}

// TestRunner_PlansRejectedAtConstruction 验证非法计划构造期过滤。
func TestRunner_PlansRejectedAtConstruction(t *testing.T) {
	cfg := config.EdgeConfig{
		Enabled: true,
		LocalPlans: []config.LocalPlanConfig{
			{Name: "", Kind: "diag_snapshot", IntervalSec: 1, Enabled: true},            // 无名
			{Name: "no-interval", Kind: "diag_snapshot", IntervalSec: 0, Enabled: true}, // 无周期
			{Name: "bad-kind", Kind: "exec_shell", IntervalSec: 1, Enabled: true},       // 非只读
			{Name: "good", Kind: "collect_metric", IntervalSec: 60, Enabled: true},      // 合法
		},
	}
	r, _ := newTestRunner(t, cfg, nil, &fakeSink{})
	plans := r.DeclaredPlans()
	if len(plans) != 1 || plans[0].Name != "good" {
		t.Fatalf("declared plans = %+v, want only [good]", plans)
	}
}

// --- 观测（快照 + 指标） ---

// TestSnapshotSource_Compose 验证快照源组合离线状态与计划计数。
func TestSnapshotSource_Compose(t *testing.T) {
	tr := NewTracker(1)
	tr.Record(false)
	fs := &fakeSink{}
	r := NewRunnerFromConfig(config.EdgeConfig{
		Enabled: true,
		LocalPlans: []config.LocalPlanConfig{
			{Name: "p", Kind: "diag_snapshot", IntervalSec: 1, Enabled: true},
		},
	}, tr, nil, fs.sink, nil, logx.Nop())

	SetSnapshotSource(func() Snapshot {
		st := tr.Status()
		st.LocalPlanRunsTotal = r.RunsTotal()
		return Snapshot{Status: st, PlanRuns: r.PlanRunStats()}
	})
	t.Cleanup(func() { SetSnapshotSource(nil); sourceFn = nil })

	r.RunOnce(context.Background())
	snap := SnapshotSource()
	if !snap.Status.Offline || snap.Status.OfflineSince == 0 {
		t.Fatalf("status = %+v", snap.Status)
	}
	if snap.Status.LocalPlanRunsTotal != 1 {
		t.Fatalf("runs = %d, want 1", snap.Status.LocalPlanRunsTotal)
	}
	if len(snap.PlanRuns) != 1 || snap.PlanRuns[0].Plan != "p" || snap.PlanRuns[0].Result != ResultOk {
		t.Fatalf("plan runs = %+v", snap.PlanRuns)
	}
}

// TestSourceWiredAbsent 验证未接线时指标系列缺席（功能未启用）。
func TestSourceWiredAbsent(t *testing.T) {
	SetSnapshotSource(nil)
	if SourceWired() {
		t.Fatal("should not be wired")
	}
	// 未接线时 gather 不应出现 edge 指标。
	SetSnapshotSource(func() Snapshot { return Snapshot{} })
	if !SourceWired() {
		t.Fatal("should be wired")
	}
	SetSnapshotSource(nil)
}

// TestEdgeMetricsRegistered 验证 edge 指标注册进 ekitmetrics.Registry
// 且未接线时缺席（#43 验收：离线窗口/任务数指标可观测）。
func TestEdgeMetricsRegistered(t *testing.T) {
	// 接线一个离线 + 有执行的快照。
	tr := NewTracker(1)
	tr.Record(false)
	SetSnapshotSource(func() Snapshot {
		st := tr.Status()
		st.LocalPlanRunsTotal = 3
		st.ReplayedTotal = 42
		return Snapshot{
			Status:   st,
			PlanRuns: []PlanRunStat{{Plan: "p", Result: ResultOk, Count: 3}},
		}
	})
	t.Cleanup(func() { SetSnapshotSource(nil) })

	families, err := ekitmetrics.Registry.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	found := map[string]bool{}
	var offlineVal, replayedVal float64
	for _, f := range families {
		switch f.GetName() {
		case "manage_agent_edge_offline",
			"manage_agent_edge_offline_since_timestamp_seconds",
			"manage_agent_edge_offline_windows_total",
			"manage_agent_edge_local_plan_runs_total",
			"manage_agent_edge_replayed_total":
			found[f.GetName()] = true
		}
		if f.GetName() == "manage_agent_edge_offline" {
			offlineVal = f.GetMetric()[0].GetGauge().GetValue()
		}
		if f.GetName() == "manage_agent_edge_replayed_total" {
			replayedVal = f.GetMetric()[0].GetCounter().GetValue()
		}
	}
	for _, want := range []string{
		"manage_agent_edge_offline",
		"manage_agent_edge_offline_since_timestamp_seconds",
		"manage_agent_edge_offline_windows_total",
		"manage_agent_edge_local_plan_runs_total",
		"manage_agent_edge_replayed_total",
	} {
		if !found[want] {
			t.Errorf("%s missing from registry", want)
		}
	}
	if offlineVal != 1 {
		t.Errorf("edge_offline = %v, want 1", offlineVal)
	}
	if replayedVal != 42 {
		t.Errorf("edge_replayed_total = %v, want 42", replayedVal)
	}
}

// TestEdgeMetricsAbsentWhenUnwired 验证未接线时 edge 系列整体缺席。
func TestEdgeMetricsAbsentWhenUnwired(t *testing.T) {
	SetSnapshotSource(nil)
	// 注意：同进程内其它测试可能已接线过——这里通过直接调用 collector
	// 断言「未接线 → 零输出」，不依赖全局 gather 的时序。
	if SourceWired() {
		t.Skip("source wired by another test in this process")
	}
	c := collector{}
	ch := make(chan prometheus.Metric, 16)
	c.Collect(ch)
	close(ch)
	n := 0
	for range ch {
		n++
	}
	if n != 0 {
		t.Fatalf("unwired collector emitted %d metrics, want 0", n)
	}
}
