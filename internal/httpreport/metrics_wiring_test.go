package httpreport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ekitmetrics "github.com/oekit/metrics"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/metrics"
)

// TestClientObservesControlPlaneRequests 验证控制面客户端的单点观测接线：
// Heartbeat 走 call() 后必须产出 manage_agent_control_plane_requests_total
// {op="heartbeat",result="success"}（op 归类在 metrics.CPOp 单源完成）。
func TestClientObservesControlPlaneRequests(t *testing.T) {
	metrics.Init("manage-agent", "test")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"message":"","data":null}`))
	}))
	defer srv.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Heartbeat(context.Background(), 42, "v0.0.0"); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if err := client.Heartbeat(context.Background(), 42, "v0.0.0"); err != nil {
		t.Fatalf("Heartbeat#2: %v", err)
	}

	families, err := ekitmetrics.Registry.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, f := range families {
		if f.GetName() != "manage_agent_control_plane_requests_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, lp := range m.GetLabel() {
				labels[lp.GetName()] = lp.GetValue()
			}
			if labels["op"] == "heartbeat" && labels["result"] == "success" {
				if got := m.GetCounter().GetValue(); got < 2 {
					t.Fatalf("heartbeat success count = %v, want >= 2", got)
				}
				return
			}
		}
	}
	t.Fatal("manage_agent_control_plane_requests_total{op=heartbeat,result=success} not found")
}

// TestPluginReporterQueueDepths 验证遥测队列深度快照可被拉取式指标消费。
func TestPluginReporterQueueDepths(t *testing.T) {
	reporter := &PluginReporter{
		metricQ:   make(chan pendingReport, pluginQueueDepth),
		eventQ:    make(chan pendingReport, eventQueueDepth),
		artifactQ: make(chan pendingReport, artifactQueueDepth),
	}
	depths := reporter.QueueDepths()
	if depths["metrics"] != 0 || depths["events"] != 0 || depths["artifacts"] != 0 {
		t.Fatalf("unexpected depths: %v", depths)
	}
	reporter.eventQ <- pendingReport{data: []byte("x")}
	if got := reporter.QueueDepths()["events"]; got != 1 {
		t.Fatalf("events depth = %d, want 1", got)
	}
}

// TestTelemetryStatsBridge 保证 Stats 快照字段与指标面载荷对得上
// （docs/telemetry-pipeline.md 自监控字段的下游契约）。
func TestTelemetryStatsBridge(t *testing.T) {
	reporter := &PluginReporter{
		metricQ:   make(chan pendingReport, pluginQueueDepth),
		eventQ:    make(chan pendingReport, eventQueueDepth),
		artifactQ: make(chan pendingReport, artifactQueueDepth),
	}
	reporter.metricsDroppedOverflow.Add(3)
	st := reporter.Stats()
	if got := st.Dropped["metrics"]["queue_overflow"]; got != 3 {
		t.Fatalf("dropped metrics/queue_overflow = %d, want 3", got)
	}
	snap := metrics.TelemetrySnapshot{
		Dropped:    st.Dropped,
		QueueDepth: reporter.QueueDepths(),
		SpoolItems: st.SpoolItems,
		SpoolBytes: st.SpoolBytes,
	}
	if snap.Dropped["metrics"]["queue_overflow"] != 3 {
		t.Fatal("snapshot bridge lost dropped counts")
	}
	if !strings.Contains(string(tierMetrics), "metrics") {
		t.Fatal("tier name mismatch")
	}
}
