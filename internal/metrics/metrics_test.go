package metrics

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	ekitmetrics "github.com/oekit/metrics"
	"github.com/prometheus/client_golang/prometheus"
)

func TestCPOp(t *testing.T) {
	cases := []struct {
		method string
		path   string
		want   string
	}{
		{"POST", "/api/v1/agents/register", "register"},
		{"POST", "/api/v1/agents/42/heartbeat", "heartbeat"},
		{"GET", "/api/v1/agents/42/repository-configs", "repository_configs"},
		{"POST", "/api/v1/agents/42/repository-configs/7/ack", "repository_ack"},
		{"POST", "/api/v1/agents/42/plugin-data", "plugin_data"},
		{"GET", "/api/v1/agents/42/command-tasks?limit=5", "command_poll"},
		{"POST", "/api/v1/agents/42/command-tasks/9/result", "command_result"},
		{"GET", "/api/v1/agents/42/ops-tasks?limit=5", "ops_poll"},
		{"POST", "/api/v1/agents/42/ops-tasks/9/result", "ops_result"},
		{"POST", "/api/v1/agents/42/inventory", "inventory"},
		{"POST", "/api/v1/agents/42/metrics", "metrics_push"},
		{"POST", "/api/v1/agents/42/topk", "topk_push"},
		{"GET", "/api/v1/agents/42/diagnosis-tasks?limit=3", "diagnosis_poll"},
		{"POST", "/api/v1/agents/42/diagnosis-tasks/9/result", "diagnosis_result"},
		{"POST", "/api/v1/agents/42/k8s-resources", "k8s_resources"},
		{"GET", "/api/v1/agents/42/relay-certificates/9", "relay_certificate"},
		{"GET", "/api/v1/agents/42/artifacts/3/download", "artifact_download"},
		{"POST", "/api/v1/agents/42/artifacts", "artifact_upload"},
		// 未登记的端点必须折叠为 other，而不是把路径本身带进指标。
		{"GET", "/api/v1/agents/42/something-new", "other"},
		{"GET", "/healthz", "other"},
	}
	for _, c := range cases {
		if got := CPOp(c.method, c.path); got != c.want {
			t.Errorf("CPOp(%s, %s) = %q, want %q", c.method, c.path, got, c.want)
		}
	}
}

func TestStatusResult(t *testing.T) {
	cases := map[string]string{
		"success": "success",
		"failed":  "failed",
		"timeout": "timeout",
		"denied":  "denied",
		"":        "unknown",
		// 控制面未来新增状态一律折叠，基数不外溢。
		"rolled_back": "other",
	}
	for in, want := range cases {
		if got := StatusResult(in); got != want {
			t.Errorf("StatusResult(%q) = %q, want %q", in, got, want)
		}
	}
}

// gatherNames 返回注册表中指定指标名的全部标签组合（拼成可断言的串）。
func gatherNames(t *testing.T, name string) []string {
	t.Helper()
	families, err := ekitmetrics.Registry.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	var out []string
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			var parts []string
			for _, lp := range m.GetLabel() {
				parts = append(parts, lp.GetName()+"="+lp.GetValue())
			}
			out = append(out, strings.Join(parts, ","))
		}
	}
	return out
}

func TestInitRegistersAndServes(t *testing.T) {
	Init("manage-agent", "v9.9.9")

	// 事件式指标：一次观测后必须能在注册表里找到。
	ObserveCP("heartbeat", 5*time.Millisecond, nil)
	ObserveCommand("success", time.Second)
	ObserveOps("failed", 2*time.Second)
	ObserveTelemetryUpload("events", 3*time.Millisecond)
	SelfupdateRoundsTotal.WithLabelValues("ok").Inc()
	CommandsRunning.Set(2)
	CommandsRunning.Set(0)

	if got := gatherNames(t, "manage_agent_control_plane_requests_total"); len(got) == 0 {
		t.Fatal("control_plane_requests_total missing after ObserveCP")
	}
	for _, want := range []string{"manage_agent_commands_total", "manage_agent_ops_tasks_total",
		"manage_agent_telemetry_upload_duration_seconds", "manage_agent_selfupdate_rounds_total",
		"manage_agent_version_info"} {
		if len(gatherNames(t, want)) == 0 {
			t.Errorf("%s missing after Init", want)
		}
	}

	// 拉取式 source：注册后 scrape 才产出，缺席时系列整体不存在。
	SetTelemetrySource(func() TelemetrySnapshot {
		return TelemetrySnapshot{
			Dropped: map[string]map[string]int64{
				"metrics": {"queue_overflow": 7},
				"events":  {"spool_write_failed": 1},
			},
			Spooled:        map[string]map[string]int64{"events": {"queue_overflow": 3}},
			Replayed:       map[string]int64{"events": 5},
			ReplayFailed:   map[string]int64{"events": 2},
			UploadFailures: map[string]int64{"metrics": 4},
			QueueDepth:     map[string]int{"metrics": 12, "events": 0, "artifacts": 1},
			SpoolItems:     3,
			SpoolBytes:     2048,
		}
	})
	SetOutboxSource(func() OutboxSnapshot {
		return OutboxSnapshot{Pending: 2, Acked: 10, Exhausted: 1, ReplaySent: 9, ReplayFailed: 1}
	})
	SetCommandQueueSource(func() int { return 5 })
	SetPluginSource(func() []PluginSnapshot {
		return []PluginSnapshot{{Name: "os-monitor", Enabled: true, State: "running", RestartCount: 2, LastRunUnix: 1700000000}}
	})
	SetHostSource(func() []Sample {
		return []Sample{
			{Name: "mem_total_kb", Value: 1024}, // KB → bytes 换算
			{Name: "net_rx_bytes", Value: 100},  // 累计量 → counter 语义
			{Name: "unknown_metric", Value: 1},  // 未登记名不进指标面
		}
	})

	families, err := ekitmetrics.Registry.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	byName := map[string]bool{}
	for _, f := range families {
		byName[f.GetName()] = true
	}
	for _, want := range []string{
		"manage_agent_telemetry_dropped_total",
		"manage_agent_telemetry_spooled_total",
		"manage_agent_telemetry_replayed_total",
		"manage_agent_telemetry_upload_failures_total",
		"manage_agent_telemetry_queue_depth",
		"manage_agent_telemetry_spool_items",
		"manage_agent_outbox_entries",
		"manage_agent_outbox_replay_total",
		"manage_agent_command_queue_depth",
		"manage_agent_plugin_state",
		"manage_agent_host_mem_total_bytes",
		"manage_agent_host_net_rx_bytes_total",
	} {
		if !byName[want] {
			t.Errorf("%s missing from registry", want)
		}
	}
	if byName["manage_agent_unknown_metric"] {
		t.Error("unregistered host sample name must not enter the metrics surface")
	}

	// KB → bytes 单位换算断言。
	for _, f := range families {
		if f.GetName() != "manage_agent_host_mem_total_bytes" {
			continue
		}
		v := f.GetMetric()[0].GetGauge().GetValue()
		if v != 1024*1024 {
			t.Errorf("host_mem_total_bytes = %v, want %v", v, float64(1024*1024))
		}
	}
}

func TestStartServer(t *testing.T) {
	Init("manage-agent", "v9.9.9")
	ObserveCP("register", time.Millisecond, nil)

	srv, err := StartServer("127.0.0.1:0", "/metrics", nil)
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() {
		_ = srv.Shutdown(t.Context())
	}()

	resp, err := http.Get("http://" + srv.Addr() + "/metrics")
	if err != nil {
		t.Fatalf("get /metrics: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	text := string(body)
	for _, want := range []string{
		"manage_agent_control_plane_requests_total",
		"manage_agent_version_info",
		"go_goroutines",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("/metrics output missing %q", want)
		}
	}

	// 端点之外一律 404（不暴露 pprof 等调试面）。
	resp404, err := http.Get("http://" + srv.Addr() + "/debug/pprof/")
	if err != nil {
		t.Fatalf("get /debug/pprof/: %v", err)
	}
	defer resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Errorf("non-metrics path status = %d, want 404", resp404.StatusCode)
	}
}

func TestStartServerRejectsBadConfig(t *testing.T) {
	if _, err := StartServer("", "/metrics", nil); err == nil {
		t.Error("empty listen address must fail")
	}
	if _, err := StartServer("127.0.0.1:0", "metrics", nil); err == nil {
		t.Error("path without leading / must fail")
	}
}

func TestSelfSamples(t *testing.T) {
	samples := SelfSamples()
	byName := map[string]float64{}
	for _, s := range samples {
		byName[s.Name] = s.Value
	}
	if _, ok := byName["agent_goroutines"]; !ok {
		t.Error("agent_goroutines missing")
	}
	if _, ok := byName["agent_uptime_seconds"]; !ok {
		t.Error("agent_uptime_seconds missing")
	}
	// Linux 上 /proc/self 可读时应有 RSS 与 CPU 差分（CPU 首次无值属正常）。
	if v, ok := byName["agent_mem_used_bytes"]; ok && v <= 0 {
		t.Errorf("agent_mem_used_bytes = %v, want > 0", v)
	}
	// source 注册后自监控派生样本随之出现。
	SetTelemetrySource(func() TelemetrySnapshot {
		return TelemetrySnapshot{
			Dropped:    map[string]map[string]int64{"metrics": {"queue_overflow": 3}, "events": {"spool_write_failed": 4}},
			SpoolItems: 6,
			SpoolBytes: 99,
		}
	})
	SetOutboxSource(func() OutboxSnapshot { return OutboxSnapshot{Pending: 8} })
	byName = map[string]float64{}
	for _, s := range SelfSamples() {
		byName[s.Name] = s.Value
	}
	if byName["agent_telemetry_dropped_total"] != 7 {
		t.Errorf("agent_telemetry_dropped_total = %v, want 7", byName["agent_telemetry_dropped_total"])
	}
	if byName["agent_outbox_pending"] != 8 {
		t.Errorf("agent_outbox_pending = %v, want 8", byName["agent_outbox_pending"])
	}
}

// TestCollectorsAreCheap 是开销护栏：拉取式采集器在 source 未注册时零输出，
// 注册后单轮 Collect 应在毫秒级完成（scrape 频率 15-60s 下占比可忽略）。
func TestCollectorsAreCheap(t *testing.T) {
	Init("manage-agent", "v9.9.9")
	collectors := []prometheus.Collector{
		&telemetryCollector{}, &outboxCollector{}, &commandQueueCollector{},
		&pluginCollector{}, &smallDataCollector{}, &largeDataCollector{}, &hostCollector{},
	}
	collectAll := func(c prometheus.Collector) int {
		ch := make(chan prometheus.Metric, 256)
		go func() {
			c.Collect(ch)
			close(ch)
		}()
		n := 0
		for range ch {
			n++
		}
		return n
	}
	start := time.Now()
	for i := 0; i < 100; i++ {
		for _, c := range collectors {
			collectAll(c)
		}
	}
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Errorf("100 rounds of collect took %v, overhead looks too high", elapsed)
	}
}
