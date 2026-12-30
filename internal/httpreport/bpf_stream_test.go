package httpreport

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
	"github.com/tuxbuddy/manage-agent/internal/plugin"
	"github.com/tuxbuddy/manage-agent/internal/sensorline"
	"github.com/tuxbuddy/manage-plugins/protocol/agent"
)

type recordingSink struct {
	mu       sync.Mutex
	payloads [][]byte
}

func (r *recordingSink) Report(data []byte, _ uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.payloads = append(r.payloads, append([]byte(nil), data...))
	return nil
}

func (r *recordingSink) snapshot() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]byte, len(r.payloads))
	copy(out, r.payloads)
	return out
}

func (r *recordingSink) len() int { return len(r.snapshot()) }

func waitCondition(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// decodeBPFBatch 解 zlib(PluginData) 并返回 DataType 与 JSON 数组条目。
func decodeBPFBatch(t *testing.T, payload []byte) (agent.DataType, []map[string]any) {
	t.Helper()
	pd := decodePluginPayload(t, payload)
	if len(pd.GetData()) == 0 {
		t.Fatalf("PluginData has no data entries")
	}
	dec := json.NewDecoder(strings.NewReader(string(pd.GetData()[0])))
	dec.UseNumber()
	var items []map[string]any
	if err := dec.Decode(&items); err != nil {
		t.Fatalf("decode batch JSON: %v (%s)", err, pd.GetData()[0])
	}
	return pd.GetDataType(), items
}

func sampleEventLine(observedAt string) string {
	return `{"schema":"bpf-event/v1","kind":"sched.runqlat","observed_at":"` + observedAt +
		`","value":1234,"unit":"nanoseconds","source":"manage-agent/ebpf-sensor",` +
		`"resource_id":"node-01","artifact_ref":"ref-1",` +
		`"labels":{"quality":"valid","window_s":15,"container_id":"c1"}}`
}

func sampleHistogramLine(observedAt string) string {
	return `{"record":"histogram","artifact_ref":"ref-1","kind":"sched.runqlat","observed_at":"` + observedAt +
		`","histogram":{"buckets":[{"le":8,"count":3},{"le":16,"count":10}]}}`
}

// TestBPFStreamSinkBatchesAndClassifies：契约事件 → data_type=42，直方图
// 产物与同 artifact_ref 事件配对后 → data_type=41（含 unit/labels/source/
// resource_id）；本地记录不进任何控制面批次。
func TestBPFStreamSinkBatchesAndClassifies(t *testing.T) {
	rep := &recordingSink{}
	sink := NewBPFStreamSink(context.Background(), rep, logx.Nop(), BPFStreamOptions{
		BatchWindow: time.Hour, // 只由显式 Flush 触发
	})
	defer sink.Close()

	at := "2026-12-14T01:02:03Z"
	sink.HandleBPFStreamRecord("ebpf_sensor", "v0.2.0", sensorline.Classify(sampleEventLine(at)))
	sink.HandleBPFStreamRecord("ebpf_sensor", "v0.2.0", sensorline.Classify(sampleHistogramLine(at)))
	sink.HandleBPFStreamRecord("ebpf_sensor", "v0.2.0", sensorline.Classify(
		`{"record":"probe.status","probe":"sched","phase":"started"}`))
	sink.HandleBPFStreamRecord("ebpf_sensor", "v0.2.0", sensorline.Classify(
		`{"record":"sched.stats","switches":12}`))
	sink.FlushBPFStream("ebpf_sensor")

	payloads := rep.snapshot()
	if len(payloads) != 2 {
		t.Fatalf("payloads = %d, want 2 (events + histograms; local records must not be sent)", len(payloads))
	}
	var sawEvent, sawHist bool
	for _, payload := range payloads {
		dt, items := decodeBPFBatch(t, payload)
		switch dt {
		case dataTypeBPFKernelEvent:
			sawEvent = true
			if len(items) != 1 {
				t.Fatalf("event batch items = %d, want 1", len(items))
			}
			ev := items[0]
			if ev["kind"] != "sched.runqlat" || ev["observed_at"] != at || ev["schema"] != "bpf-event/v1" {
				t.Fatalf("event item = %+v", ev)
			}
			if _, isRecord := ev["record"]; isRecord {
				t.Fatalf("local record leaked into 42 batch: %+v", ev)
			}
		case dataTypeBPFHistogram:
			sawHist = true
			if len(items) != 1 {
				t.Fatalf("histogram batch items = %d, want 1", len(items))
			}
			hist := items[0]
			if hist["schema"] != "bpf-event/v1" || hist["kind"] != "sched.runqlat" {
				t.Fatalf("histogram envelope = %+v", hist)
			}
			if hist["unit"] != "nanoseconds" {
				t.Fatalf("histogram unit = %v, want inherited from paired event", hist["unit"])
			}
			if hist["observed_at"] != at || hist["artifact_ref"] != "ref-1" {
				t.Fatalf("histogram observed_at/artifact_ref = %+v", hist)
			}
			if hist["source"] != "manage-agent/ebpf-sensor" || hist["resource_id"] != "node-01" {
				t.Fatalf("histogram identity fields not inherited: %+v", hist)
			}
			labels, _ := hist["labels"].(map[string]any)
			if labels["quality"] != "valid" || labels["container_id"] != "c1" {
				t.Fatalf("histogram labels not inherited: %+v", hist["labels"])
			}
			buckets, _ := hist["buckets"].([]any)
			if len(buckets) != 2 {
				t.Fatalf("histogram buckets = %+v", hist["buckets"])
			}
			if _, isRecord := hist["record"]; isRecord {
				t.Fatalf("local record field leaked into 41 item: %+v", hist)
			}
		default:
			t.Fatalf("unexpected data_type %v", dt)
		}
	}
	if !sawEvent || !sawHist {
		t.Fatalf("missing batches: event=%v hist=%v", sawEvent, sawHist)
	}
}

// TestBPFStreamSinkBatchThresholdAndWindow：200 行/字节阈值立即 flush；
// 时间窗口到期自动 flush。
func TestBPFStreamSinkBatchThresholdAndWindow(t *testing.T) {
	rep := &recordingSink{}
	sink := NewBPFStreamSink(context.Background(), rep, logx.Nop(), BPFStreamOptions{
		BatchWindow:   time.Hour,
		BatchMaxLines: 2,
	})
	at := "2026-12-14T01:02:03Z"
	for i := 0; i < 2; i++ {
		sink.HandleBPFStreamRecord("ebpf_sensor", "v1", sensorline.Classify(sampleEventLine(at)))
	}
	waitCondition(t, 2*time.Second, "batch flush at max lines", func() bool { return rep.len() == 1 })
	dt, items := decodeBPFBatch(t, rep.snapshot()[0])
	if dt != dataTypeBPFKernelEvent || len(items) != 2 {
		t.Fatalf("batch = type %v items %d", dt, len(items))
	}
	// 两行直方图也触发阈值 flush。
	for i := 0; i < 2; i++ {
		sink.HandleBPFStreamRecord("ebpf_sensor", "v1", sensorline.Classify(sampleHistogramLine(at)))
	}
	waitCondition(t, 2*time.Second, "histogram batch flush", func() bool { return rep.len() == 2 })
	dt, items = decodeBPFBatch(t, rep.snapshot()[1])
	if dt != dataTypeBPFHistogram || len(items) != 2 {
		t.Fatalf("histogram batch = type %v items %d", dt, len(items))
	}
	sink.Close()

	// 时间窗口到期自动 flush。
	rep2 := &recordingSink{}
	sink2 := NewBPFStreamSink(context.Background(), rep2, logx.Nop(), BPFStreamOptions{
		BatchWindow: 20 * time.Millisecond,
	})
	defer sink2.Close()
	sink2.HandleBPFStreamRecord("ebpf_sensor", "v1", sensorline.Classify(sampleEventLine(at)))
	waitCondition(t, 2*time.Second, "timer flush", func() bool { return rep2.len() == 1 })
}

// TestBPFStreamSinkDropsInvalidContractRecords：非法事件/直方图不进控制面
// （不污染 kind 表），合法记录不受影响。
func TestBPFStreamSinkDropsInvalidContractRecords(t *testing.T) {
	rep := &recordingSink{}
	sink := NewBPFStreamSink(context.Background(), rep, logx.Nop(), BPFStreamOptions{
		BatchWindow: time.Hour,
	})
	defer sink.Close()

	// 未知 kind 的 bpf-event/v1：契约校验拒绝。
	sink.HandleBPFStreamRecord("e", "v1", sensorline.Classify(
		`{"schema":"bpf-event/v1","kind":"sched.nope","observed_at":"2026-12-14T00:00:00Z","value":1,"unit":"nanoseconds"}`))
	// 桶乱序直方图：共享直方图校验拒绝。
	sink.HandleBPFStreamRecord("e", "v1", sensorline.Classify(
		`{"record":"histogram","kind":"sched.runqlat","observed_at":"2026-12-14T00:00:00Z","histogram":{"buckets":[{"le":10,"count":1},{"le":5,"count":2}]}}`))
	// 非契约本地记录：不进批次。
	sink.HandleBPFStreamRecord("e", "v1", sensorline.Classify(`{"record":"probe.status","phase":"started"}`))
	// 合法未配对直方图：仍可按自身字段构造 41 批次。
	sink.HandleBPFStreamRecord("e", "v1", sensorline.Classify(
		`{"record":"histogram","artifact_ref":"ref-x","kind":"sched.runqlat","observed_at":"2026-12-14T00:00:00Z","histogram":{"buckets":[{"le":8,"count":3}]}}`))
	sink.FlushBPFStream("e")

	payloads := rep.snapshot()
	if len(payloads) != 1 {
		t.Fatalf("payloads = %d, want 1 (only valid histogram)", len(payloads))
	}
	dt, items := decodeBPFBatch(t, payloads[0])
	if dt != dataTypeBPFHistogram || len(items) != 1 {
		t.Fatalf("batch = %v items=%d", dt, len(items))
	}
	if items[0]["kind"] != "sched.runqlat" || items[0]["unit"] != "nanoseconds" ||
		items[0]["artifact_ref"] != "ref-x" {
		t.Fatalf("unpaired histogram item = %+v", items[0])
	}
}

// TestBPFStreamEventsTierSpoolAndReplay（验收）：bpf 41/42 载荷经 events 级
// 管道；控制面断链时落盘 spool、恢复后补发，原始 observed_at 不丢。
func TestBPFStreamEventsTierSpoolAndReplay(t *testing.T) {
	oldInterval := telemetryReplayInterval
	telemetryReplayInterval = 20 * time.Millisecond
	defer func() { telemetryReplayInterval = oldInterval }()

	dir := filepath.Join(t.TempDir(), "spool")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	var healthy atomic.Bool
	var mu sync.Mutex
	var uploaded [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if !healthy.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		mu.Lock()
		uploaded = append(uploaded, raw)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true,"rows":1}}`))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	reporter := NewPluginReporter(ctx, client, func() uint64 { return 7 }, logx.Nop(),
		TelemetryOptions{
			SpoolDir:       dir,
			SpoolLimits:    TelemetrySpoolLimits{MaxBytes: 1 << 20},
			UploadAttempts: 1,
			UploadDeadline: time.Second,
		})
	// NewPluginReporter 注册进程级心跳统计源；测试结束注销，避免污染
	// 同包后续用例（client_test 期望仅 report_spool）。
	t.Cleanup(func() { heartbeat.UnregisterStats(heartbeat.MechanismTelemetrySpool) })

	sink := NewBPFStreamSink(ctx, reporter, logx.Nop(), BPFStreamOptions{BatchWindow: time.Hour})
	defer sink.Close()
	at := "2026-12-14T02:03:04Z"
	sink.HandleBPFStreamRecord("ebpf_sensor", "v1", sensorline.Classify(sampleEventLine(at)))
	sink.HandleBPFStreamRecord("ebpf_sensor", "v1", sensorline.Classify(sampleHistogramLine(at)))
	sink.FlushBPFStream("ebpf_sensor")

	// 控制面不可用：两条载荷必须落盘 spool（events 级）。
	waitCondition(t, 5*time.Second, "spooled bpf payloads", func() bool {
		items, _ := reporter.spool.backlog()
		return items >= 2
	})
	mu.Lock()
	if len(uploaded) != 0 {
		mu.Unlock()
		t.Fatalf("unexpected successful uploads while unhealthy: %d", len(uploaded))
	}
	mu.Unlock()

	// 控制面恢复：spool 补发，原始 observed_at 原样保留。
	healthy.Store(true)
	waitCondition(t, 5*time.Second, "replayed bpf payloads", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(uploaded) >= 2
	})
	mu.Lock()
	payloads := append([][]byte(nil), uploaded...)
	mu.Unlock()
	var gotTypes []agent.DataType
	for _, payload := range payloads {
		dt, items := decodeBPFBatch(t, payload)
		gotTypes = append(gotTypes, dt)
		if len(items) == 0 || items[0]["observed_at"] != at {
			t.Fatalf("replayed payload data_type=%v lost original observed_at: %+v", dt, items)
		}
	}
	seen := map[agent.DataType]bool{}
	for _, dt := range gotTypes {
		seen[dt] = true
	}
	if !seen[dataTypeBPFKernelEvent] || !seen[dataTypeBPFHistogram] {
		t.Fatalf("replayed data types = %v, want 41 and 42", gotTypes)
	}
}

// TestBPFStreamPluginManagerIntegration（验收端到端）：插件管理器接管
// daemon 常驻插件 stdout → 共享分类器 → sink → events 级遥测管道。本地
// 记录不进入控制面批次。
func TestBPFStreamPluginManagerIntegration(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	execPath := filepath.Join(execDir, "ebpf_sensor.sh")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' '" + sampleEventLine("2026-12-14T03:04:05Z") + "'\n" +
		"printf '%s\\n' '" + sampleHistogramLine("2026-12-14T03:04:05Z") + "'\n" +
		"printf '%s\\n' '{\"record\":\"probe.status\",\"probe\":\"sched\",\"phase\":\"started\"}'\n"
	if err := os.WriteFile(execPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}
	yaml := `name: ebpf_sensor
mode: daemon
exec_path: ` + execPath + `
enable: true
run_on_boot: false
version: v0.2.0
`
	if err := os.WriteFile(filepath.Join(confDir, "ebpf_sensor.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	cfg := &config.Config{
		PluginsConfDir: confDir,
		Telemetry: config.TelemetryConfig{
			BPFStream: config.BPFStreamConfig{Enabled: true},
		},
	}
	mgr, err := plugin.NewPluginManager(cfg, logx.Nop())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	rep := &recordingSink{}
	sink := NewBPFStreamSink(context.Background(), rep, logx.Nop(), BPFStreamOptions{
		BatchWindow: time.Hour,
	})
	defer sink.Close()
	mgr.SetBPFStreamSink(sink)
	if err := mgr.RunNow("ebpf_sensor"); err != nil {
		t.Fatalf("RunNow: %v", err)
	}
	defer mgr.Stop()

	waitCondition(t, 5*time.Second, "two classified batches", func() bool { return rep.len() >= 2 })
	types := map[agent.DataType]bool{}
	for _, payload := range rep.snapshot() {
		dt, items := decodeBPFBatch(t, payload)
		types[dt] = true
		for _, item := range items {
			if _, isRecord := item["record"]; isRecord {
				t.Fatalf("local record leaked into control-plane batch (data_type %v): %+v", dt, item)
			}
			if item["observed_at"] != "2026-12-14T03:04:05Z" {
				t.Fatalf("observed_at altered: %+v", item)
			}
		}
	}
	if !types[dataTypeBPFKernelEvent] || !types[dataTypeBPFHistogram] {
		t.Fatalf("data types = %v, want 41 and 42", types)
	}
}

// TestSensorCaptureSharedClassifierAndBoundedLines：诊断路径复用共享
// sensorline 分类器（事件/直方图/本地记录/非 JSON），超长行丢行并计入
// dropped，不分片、不崩溃。
func TestSensorCaptureSharedClassifierAndBoundedLines(t *testing.T) {
	cap := newSensorCapture()
	at := "2026-12-14T00:00:00Z"
	input := sampleEventLine(at) + "\n" +
		sampleHistogramLine(at) + "\n" +
		`{"record":"probe.status","probe":"offcpu","phase":"started"}` + "\n" +
		"plain noise\n" +
		strings.Repeat("x", diagnosisMaxLineBytes+10) + "\n" +
		`{"record":"offcpu.stacks","stacks":[{"pid":1}]}` + "\n"
	// 模拟分块到达（跨块拆行）。
	data := []byte(input)
	for len(data) > 0 {
		n := 37
		if n > len(data) {
			n = len(data)
		}
		if _, err := cap.Write(data[:n]); err != nil {
			t.Fatalf("Write: %v", err)
		}
		data = data[n:]
	}
	events, histos, records, lines := cap.snapshot()
	if len(events) != 1 || len(histos) != 1 || len(records) != 2 {
		t.Fatalf("classified counts: events=%d histos=%d records=%d", len(events), len(histos), len(records))
	}
	if len(lines) != 5 { // 4 正常行 + 1 原始噪声行；超长行被丢弃
		t.Fatalf("captured raw lines = %d, want 5", len(lines))
	}
	if cap.droppedCount() != 1 {
		t.Fatalf("dropped = %d, want 1 (oversized line)", cap.droppedCount())
	}
	if !cap.probeStarted() {
		t.Fatal("probeStarted should see shared-classified probe.status record")
	}
	if !cap.hasRecord("offcpu.stacks") {
		t.Fatal("offcpu.stacks record missing")
	}
}
