package httpreport

import (
	"bytes"
	"compress/zlib"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oekit/logx"
	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"google.golang.org/protobuf/proto"
)

// buildTelemetryPayload 构造指定 DataType 的 zlib PluginData 载荷（与
// plugins/sdk 的线上形态一致），Data 携带可识别的条目内容。
func buildTelemetryPayload(t *testing.T, dt agent.DataType, entry string) []byte {
	t.Helper()
	pd := &agent.PluginData{
		Name:     "telemetry-test",
		Version:  "v1",
		DataType: dt,
		Data:     [][]byte{[]byte(entry)},
	}
	raw, err := proto.Marshal(pd)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	if _, err := w.Write(raw); err != nil {
		t.Fatalf("compress: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("compress close: %v", err)
	}
	return buf.Bytes()
}

func decodeTelemetryEntry(t *testing.T, payload []byte) agent.DataType {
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
		t.Fatalf("unmarshal: %v", err)
	}
	return pd.GetDataType()
}

func TestClassifyTelemetry(t *testing.T) {
	cases := []struct {
		name string
		dt   agent.DataType
		want telemetryTier
	}{
		{"metrics", agent.DataType_TMMetricsType, tierMetrics},
		{"metrics json", agent.DataType_TMMetricsJsonType, tierMetrics},
		{"ts metric", agent.DataType_TMTsMetricType, tierMetrics},
		{"otlp metrics", agent.DataType_OTLPMetricsType, tierMetrics},
		{"prometheus", agent.DataType_PrometheusMetricsType, tierMetrics},
		{"kernel event log", agent.DataType_TMLogsType, tierEvents},
		{"otlp logs", agent.DataType_OTLPLogsType, tierEvents},
		{"flamegraph bytes", agent.DataType_TMByteType, tierArtifacts},
		{"ts bytes", agent.DataType_TMTsByteType, tierArtifacts},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyTelemetry(buildTelemetryPayload(t, tc.dt, "x")); got != tc.want {
				t.Fatalf("classify = %q, want %q", got, tc.want)
			}
		})
	}
	// 解析失败（非 zlib / 非 PluginData）→ metrics 历史默认通道。
	if got := classifyTelemetry([]byte("not-a-payload")); got != tierMetrics {
		t.Fatalf("garbage classify = %q, want metrics", got)
	}
}

// TestTelemetrySpool_FIFOAndRestart 验证 spool FIFO 顺序与「重启后继续补发」。
func TestTelemetrySpool_FIFOAndRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	spool, err := newTelemetrySpool(dir, 0)
	if err != nil {
		t.Fatalf("new spool: %v", err)
	}
	for _, entry := range []string{"first", "second", "third"} {
		if err := spool.push(tierEvents, []byte(entry), 1); err != nil {
			t.Fatalf("push %s: %v", entry, err)
		}
	}
	// FIFO：最旧的先出。
	path, data, err := spool.pop(tierEvents)
	if err != nil || path == "" || string(data) != "first" {
		t.Fatalf("pop = %q %q %v", path, data, err)
	}
	if err := spool.remove(path); err != nil {
		t.Fatalf("remove: %v", err)
	}
	// 模拟进程重启：新实例打开同一目录，积压与顺序保留（原始字节不丢）。
	reborn, err := newTelemetrySpool(dir, 0)
	if err != nil {
		t.Fatalf("reopen spool: %v", err)
	}
	items, bytesUsed := reborn.backlog()
	if items != 2 || bytesUsed <= 0 {
		t.Fatalf("backlog after restart = %d items %d bytes, want 2 items", items, bytesUsed)
	}
	_, data, err = reborn.pop(tierEvents)
	if err != nil || string(data) != "second" {
		t.Fatalf("pop after restart = %q %v, want second", data, err)
	}
}

// TestTelemetrySpool_CapEvictsOldest 验证容量上限淘汰最旧（层级内隔离）。
func TestTelemetrySpool_CapEvictsOldest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	// 每条 ~300 字节，容量 1KB 只够 ~3 条。
	spool, err := newTelemetrySpool(dir, 1024)
	if err != nil {
		t.Fatalf("new spool: %v", err)
	}
	for i := 0; i < 10; i++ {
		if err := spool.push(tierEvents, bytes.Repeat([]byte{byte(i)}, 300), uint64(i)); err != nil {
			t.Fatalf("push %d: %v", i, err)
		}
	}
	items, bytesUsed := spool.backlog()
	if items > 4 || bytesUsed > 1024 {
		t.Fatalf("backlog = %d items %d bytes; cap not enforced", items, bytesUsed)
	}
	// 淘汰的是最旧：最早序号已不在。
	_, data, err := spool.pop(tierEvents)
	if err != nil || data == nil || data[0] == 0 {
		t.Fatalf("oldest item should have been evicted, got %v err %v", data, err)
	}
}

// TestPluginReporterEventsSpooledAndReplayed（验收：队列满/上传失败时
// OOM 等关键事件进入磁盘 spool 并在控制面恢复后补发，原始时间戳不丢）。
func TestPluginReporterEventsSpooledAndReplayed(t *testing.T) {
	// replay 周期在构造 reporter 前设置（构造时读取一次）。
	oldInterval := telemetryReplayInterval
	telemetryReplayInterval = 30 * time.Millisecond
	defer func() { telemetryReplayInterval = oldInterval }()

	dir := filepath.Join(t.TempDir(), "spool")
	var healthy atomic.Bool
	var eventsSeen atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if decodeTelemetryEntry(t, raw) == agent.DataType_TMLogsType {
			eventsSeen.Add(1)
		}
		if !healthy.Load() {
			// 控制面故障：事件上传失败 → 落盘。
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	reporter := NewPluginReporter(context.Background(), client, func() uint64 { return 7 }, logx.Nop(),
		TelemetryOptions{
			SpoolDir:       dir,
			SpoolMaxBytes:  1 << 20,
			UploadAttempts: 1, // 快速失败 → 落盘
			UploadDeadline: time.Second,
		})

	eventPayload := buildTelemetryPayload(t, agent.DataType_TMLogsType, "oom-kill-evidence")

	// 阶段一：控制面不可用 → 事件进 spool，不丢弃。
	healthy.Store(false)
	for i := 0; i < eventQueueDepth+10; i++ {
		if err := reporter.Report(eventPayload, uint64(i)); err != nil {
			t.Fatalf("report %d: %v", i, err)
		}
	}
	waitFor(t, func() bool {
		st := reporter.Stats()
		spooled := st.Spooled[string(tierEvents)]["queue_overflow"] + st.Spooled[string(tierEvents)]["upload_failed"]
		return spooled > 0 && st.Dropped[string(tierEvents)]["spool_write_failed"] == 0
	}) // 复用 plugin_reporter_test.go 的 2 参 waitFor
	if items, _ := reporter.spool.backlog(); items == 0 {
		t.Fatalf("no events spooled")
	}
	// 内存队列最终清空（全部上传失败转落盘）。
	waitFor(t, func() bool { return len(reporter.eventQ) == 0 })

	// 阶段二：控制面恢复 → spool 积压被补发，文件清空。
	healthy.Store(true)
	waitFor(t, func() bool {
		st := reporter.Stats()
		return st.Replayed[string(tierEvents)] > 0 && st.SpoolItems == 0
	})
	if _, err := os.Stat(filepath.Join(dir, "events")); err != nil {
		t.Fatalf("spool dir vanished: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "events"))
	if len(entries) != 0 {
		t.Fatalf("spool not fully replayed: %d files left", len(entries))
	}
	if eventsSeen.Load() == 0 {
		t.Fatalf("replayed events did not reach the control plane")
	}
}

// TestPluginReporter_EventsNotStarvedByMetrics（验收：大批量指标上报时
// 事件通道不挨饿）。指标上传被挂起占住 metrics 通道，事件仍然即时上传。
func TestPluginReporter_EventsNotStarvedByMetrics(t *testing.T) {
	releaseMetrics := make(chan struct{})
	eventArrived := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if decodeTelemetryEntry(t, raw) == agent.DataType_TMMetricsType {
			<-releaseMetrics // 挂住 metrics 通道
		} else {
			select {
			case eventArrived <- raw:
			default:
			}
		}
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	reporter := NewPluginReporter(context.Background(), client, func() uint64 { return 7 }, logx.Nop(),
		TelemetryOptions{SpoolDir: filepath.Join(t.TempDir(), "spool")})

	metricsPayload := buildTelemetryPayload(t, agent.DataType_TMMetricsType, "metric")
	// 灌满 metrics 队列（第一条挂住上传循环，其余堆在队列里）。
	for i := 0; i < pluginQueueDepth+2; i++ {
		_ = reporter.Report(metricsPayload, uint64(i))
	}
	// 事件必须不被 metrics 阻塞。
	eventPayload := buildTelemetryPayload(t, agent.DataType_TMLogsType, "oom")
	start := time.Now()
	if err := reporter.Report(eventPayload, 42); err != nil {
		t.Fatalf("report event: %v", err)
	}
	select {
	case got := <-eventArrived:
		if !bytes.Equal(got, eventPayload) {
			t.Fatalf("event payload mismatch")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("event channel starved by metrics backlog")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("event took %s", elapsed)
	}
	close(releaseMetrics)
}

// TestPluginReporterStatsDroppedCounters（验收：丢弃数、spool 深度、上传
// 失败次数均可查询）。
func TestPluginReporterStatsDroppedCounters(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	reporter := NewPluginReporter(context.Background(), client, func() uint64 { return 9 }, logx.Nop(), TelemetryOptions{})
	metricsPayload := buildTelemetryPayload(t, agent.DataType_TMMetricsType, "m")
	for i := 0; i < pluginQueueDepth+20; i++ {
		_ = reporter.Report(metricsPayload, uint64(i))
	}
	st := reporter.Stats()
	if st.Dropped[string(tierMetrics)]["queue_overflow"] == 0 {
		t.Fatalf("metrics queue_overflow counter missing: %+v", st.Dropped)
	}
	close(release)
}
