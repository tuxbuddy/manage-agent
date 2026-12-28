package httpreport

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oekit/concurrency/ratelimit"
	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/edge"
	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
	"github.com/tuxbuddy/manage-plugins/protocol/agent"
	"google.golang.org/protobuf/proto"
)

// decodePluginPayload 解 zlib(PluginData) 载荷（与线上口径一致）。
func decodePluginPayload(t *testing.T, payload []byte) *agent.PluginData {
	t.Helper()
	zr, err := zlib.NewReader(bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("zlib: %v", err)
	}
	raw, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var pd agent.PluginData
	if err := proto.Unmarshal(raw, &pd); err != nil {
		t.Fatalf("unmarshal PluginData: %v", err)
	}
	return &pd
}

// TestReachabilityHook_TransportFailure 验证可达性钩子：传输层失败报
// 不可达、收到响应即可达（401/业务错误不算离线——#43 离线判定语义）。
func TestReachabilityHook_TransportFailure(t *testing.T) {
	var reachable []bool
	record := func(ok bool) { reachable = append(reachable, ok) }

	// 活着的服务：任何响应（含 500）都算可达。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client.SetReachabilityHook(record)
	if err := client.Heartbeat(context.Background(), 1, "v"); err == nil {
		t.Fatal("500 should return error from call()")
	}
	// 500 → 有响应 → 可达。
	if len(reachable) != 1 || !reachable[0] {
		t.Fatalf("reachable = %v, want [true] (response received)", reachable)
	}
	srv.Close()

	// 服务关闭 → 传输失败 → 不可达。
	if err := client.Heartbeat(context.Background(), 1, "v"); err == nil {
		t.Fatal("closed server should error")
	}
	if len(reachable) != 2 || reachable[1] {
		t.Fatalf("reachable = %v, want [true false] (transport failure)", reachable)
	}
}

// TestReachabilityHook_UnsetSafe 验证未接线时不 panic。
func TestReachabilityHook_UnsetSafe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer srv.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Heartbeat(context.Background(), 1, "v"); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
}

// TestTokenBucket_Rate 验证令牌桶限速语义（#43 验收：补发限速）：
// 满桶先放行 burst 条，随后按 rate/s 补充，桶空拒绝。
func TestTokenBucket_Rate(t *testing.T) {
	fake := time.Now()
	b := ratelimit.NewTokenBucketFloat(10, 10, // 10/s，burst=10
		ratelimit.WithTokenClock(func() time.Time { return fake }))

	allowed := 0
	for i := 0; i < 15; i++ {
		if b.Allow() {
			allowed++
		}
	}
	if allowed != 10 {
		t.Fatalf("initial burst allowed = %d, want 10", allowed)
	}
	// 时间推进 0.5s → 补充 5 个令牌。
	fake = fake.Add(500 * time.Millisecond)
	allowed = 0
	for i := 0; i < 10; i++ {
		if b.Allow() {
			allowed++
		}
	}
	if allowed != 5 {
		t.Fatalf("after 0.5s allowed = %d, want 5", allowed)
	}
	// 桶空再取 → 拒绝。
	if b.Allow() {
		t.Fatal("empty bucket should deny")
	}
	// 超额补充被 burst 封顶。
	fake = fake.Add(time.Hour)
	if !b.Allow() {
		t.Fatal("refill should allow at least one")
	}
	allowed = 1
	for i := 0; i < 100; i++ {
		if b.Allow() {
			allowed++
		}
	}
	if allowed != 10 {
		t.Fatalf("burst cap = %d, want 10 (capped at burst)", allowed)
	}
}

// newSpoolReporter 构造带磁盘 spool 的 reporter（测试用）；ctx 在测试
// 结束时取消，避免后台循环泄漏到其它测试。
func newSpoolReporter(t *testing.T, serverURL string, rate int) (*PluginReporter, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "spool")
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: serverURL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r := NewPluginReporter(ctx, client, func() uint64 { return 7 }, logx.Nop(),
		TelemetryOptions{
			SpoolDir:         dir,
			SpoolLimits:      TelemetrySpoolLimits{MaxBytes: 1 << 20},
			UploadAttempts:   1,
			UploadDeadline:   time.Second,
			ReplayRatePerSec: rate,
		})
	return r, dir
}

// TestReplay_RateLimitedPacing 验收：恢复后补发有限速，不产生瞬间
// 突发（#43 验收 2）。低速限速下断言「短时间内未全部补完」+ 最终全部
// 补完——速率边界用宽松余量避免时序抖动。
func TestReplay_RateLimitedPacing(t *testing.T) {
	oldInterval := telemetryReplayInterval
	telemetryReplayInterval = 20 * time.Millisecond
	defer func() { telemetryReplayInterval = oldInterval }()

	var uploaded atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		uploaded.Add(1)
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true,"rows":1}}`))
	}))
	defer srv.Close()

	// rate=5/s（burst 5）：6 条至少需要 ~200ms 才能补完。
	reporter, dir := newSpoolReporter(t, srv.URL, 5)
	for i := 0; i < 6; i++ {
		if !reporter.spoolPush(tierEvents, buildTelemetryPayload(t, agent.DataType_TMLogsType, "e"), uint64(i), true) {
			t.Fatal("spoolPush failed")
		}
	}
	// 注意：NewPluginReporter 已启动 replayLoop（其 ctx 为构造入参），
	// 这里不再另起一条，避免双循环重复补发。

	// 40ms 后：令牌桶 burst=5，绝不可能 6 条全部发完 → 限速生效。
	time.Sleep(40 * time.Millisecond)
	if n := uploaded.Load(); n >= 6 {
		t.Fatalf("uploaded %d/6 within 40ms — replay not rate limited", n)
	}
	// 最终全部补完（5/s → 6 条 ≈ 1.2s，给足余量）。
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if uploaded.Load() >= 6 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := uploaded.Load(); n < 6 {
		t.Fatalf("uploaded %d/6, want all replayed eventually", n)
	}
	_ = dir
}

// TestBuildPlanSink_SpoolsAsPluginData 验证本地计划结果被包装成
// zlib(PluginData) 落 events 层 spool，DataType 按 kind 映射
// （collect_metric → metrics，diag_snapshot → events，#43）。
func TestBuildPlanSink_SpoolsAsPluginData(t *testing.T) {
	reporter, dir := newSpoolReporter(t, "http://127.0.0.1:1", 0) // 上传必然失败，仅测落盘
	sink := buildPlanSink(reporter)

	if err := sink(edge.PlanResult{Plan: "m1", Kind: "collect_metric", TS: 1, OK: true}); err != nil {
		t.Fatalf("sink collect_metric: %v", err)
	}
	if err := sink(edge.PlanResult{Plan: "d1", Kind: "diag_snapshot", TS: 2, OK: true}); err != nil {
		t.Fatalf("sink diag_snapshot: %v", err)
	}
	items, _ := reporter.spool.backlog()
	if items != 2 {
		t.Fatalf("spool backlog = %d, want 2", items)
	}

	// 逐条弹出解码，断言 DataType 与载荷内容。
	type expect struct {
		plan string
		dt   agent.DataType
	}
	want := []expect{{"m1", agent.DataType_TMMetricsType}, {"d1", agent.DataType_TMLogsType}}
	for _, w := range want {
		path, data, err := reporter.spool.pop(tierEvents)
		if err != nil || data == nil {
			t.Fatalf("pop: %v", err)
		}
		// pop 不删除文件（与生产 replayOne 一致：成功后由调用方 remove）。
		if err := reporter.spool.remove(path); err != nil {
			t.Fatalf("remove: %v", err)
		}
		pd := decodePluginPayload(t, data)
		if pd.GetDataType() != w.dt {
			t.Fatalf("plan %s DataType = %v, want %v", w.plan, pd.GetDataType(), w.dt)
		}
		if !strings.Contains(pd.GetName(), w.plan) {
			t.Fatalf("name = %q, want contains %q", pd.GetName(), w.plan)
		}
		var res edge.PlanResult
		if err := json.Unmarshal(pd.GetData()[0], &res); err != nil {
			t.Fatalf("result payload not JSON: %v", err)
		}
		if res.Plan != w.plan {
			t.Fatalf("result.Plan = %q, want %q", res.Plan, w.plan)
		}
	}
	_ = dir
}

// TestPlanSink_SpoolUnavailable 验证 spool 未配置时 sink 返回 error
// （调用方把该次计划执行计为 error，不静默）。
func TestPlanSink_SpoolUnavailable(t *testing.T) {
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	reporter := NewPluginReporter(context.Background(), client, func() uint64 { return 7 }, logx.Nop(),
		TelemetryOptions{}) // 无 SpoolDir
	sink := buildPlanSink(reporter)
	if err := sink(edge.PlanResult{Plan: "p", Kind: "diag_snapshot"}); err == nil {
		t.Fatal("sink should fail when spool unavailable")
	}
}

// TestEdgeOfflinePlan_EndToEnd 验收核心链路（#43 验收 1）：
// 控制面不可达 → 本地计划执行 → 结果落遥测 spool → 恢复后补发上报。
func TestEdgeOfflinePlan_EndToEnd(t *testing.T) {
	oldInterval := telemetryReplayInterval
	telemetryReplayInterval = 20 * time.Millisecond
	defer func() { telemetryReplayInterval = oldInterval }()

	var healthy atomic.Bool
	var planUploads atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if !healthy.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		planUploads.Add(1)
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true,"rows":1}}`))
	}))
	defer srv.Close()

	reporter, _ := newSpoolReporter(t, srv.URL, 0) // 不限速，聚焦链路
	sink := buildPlanSink(reporter)

	// 离线探测：失败连击 → 离线。
	tracker := edge.NewTracker(2)
	tracker.Record(false)
	tracker.Record(false)
	if !tracker.Offline() {
		t.Fatal("tracker should be offline")
	}

	// 本地计划：仅离线时执行。
	runner := edge.NewRunnerFromConfig(config.EdgeConfig{
		Enabled: true,
		LocalPlans: []config.LocalPlanConfig{
			{Name: "edge-plan", Kind: "diag_snapshot", IntervalSec: 1, Enabled: true,
				Command: "echo edge-plan-payload"},
		},
	}, tracker, nil, sink, nil, logx.Nop())
	runner.RunOnce(context.Background())

	items, _ := reporter.spool.backlog()
	if items == 0 {
		t.Fatal("plan result should be spooled while offline")
	}

	// 恢复 → 补发（replayLoop 由构造器启动，这里只等它消化完）。
	healthy.Store(true)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if items, _ = reporter.spool.backlog(); items == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if items, _ := reporter.spool.backlog(); items != 0 {
		t.Fatalf("spool not drained after recovery: %d left", items)
	}
	if planUploads.Load() == 0 {
		t.Fatal("plan result did not reach control plane after recovery")
	}
	// 观测：恢复后窗口关闭，补发计数可见。
	tracker.Record(true)
	if tracker.Offline() {
		t.Fatal("tracker should be online after recovery")
	}
}

// TestHeartbeat_CarriesEdgeBlock 验收：离线窗口起止与补发条数随心跳
// 上报（#43 验收 3）。
func TestHeartbeat_CarriesEdgeBlock(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer srv.Close()

	tracker := edge.NewTracker(1)
	tracker.Record(false) // 立即离线
	heartbeat.RegisterBlock("edge", func() any {
		st := tracker.Status()
		st.LocalPlanRunsTotal = 7
		st.ReplayedTotal = 42
		return st
	})
	t.Cleanup(func() { heartbeat.UnregisterBlock("edge") })

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Heartbeat(context.Background(), 9, "v1"); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}

	raw, err := json.Marshal(body["edge"])
	if err != nil {
		t.Fatalf("marshal edge block: %v", err)
	}
	var st struct {
		Offline             bool  `json:"offline"`
		OfflineSince        int64 `json:"offline_since"`
		OfflineWindowsTotal int64 `json:"offline_windows_total"`
		LocalPlanRunsTotal  int64 `json:"local_plan_runs_total"`
		ReplayedTotal       int64 `json:"replayed_total"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("unmarshal edge block: %v (raw=%s)", err, raw)
	}
	if !st.Offline || st.OfflineSince == 0 {
		t.Fatalf("edge block = %+v, want offline with since", st)
	}
	if st.OfflineWindowsTotal != 1 {
		t.Fatalf("windows = %d, want 1", st.OfflineWindowsTotal)
	}
	if st.LocalPlanRunsTotal != 7 || st.ReplayedTotal != 42 {
		t.Fatalf("runs/replayed = %d/%d, want 7/42", st.LocalPlanRunsTotal, st.ReplayedTotal)
	}
}
