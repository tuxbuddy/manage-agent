package httpreport

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oekit/logx"
	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
	"github.com/tuxbuddy/manage-plugins/protocol/agent"
	"google.golang.org/protobuf/proto"
)

// buildTelemetryPayload 构造指定 DataType 的 zlib PluginData 载荷（与
// manage-plugins/sdk 的线上形态一致），Data 携带可识别的条目内容。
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
		{"bpf histogram", dataTypeBPFHistogram, tierEvents},
		{"bpf kernel event", dataTypeBPFKernelEvent, tierEvents},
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
	spool, err := newTelemetrySpool(dir, TelemetrySpoolLimits{}, nil)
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
	reborn, err := newTelemetrySpool(dir, TelemetrySpoolLimits{}, nil)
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
	spool, err := newTelemetrySpool(dir, TelemetrySpoolLimits{MaxBytes: 1024}, nil)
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

// waitForWithin 是 waitFor 的可配超时版本：用于工作量大的用例
// （数百条事件逐条落盘 + 逐条补发），固定 2s 在并行负载下会假失败。
func waitForWithin(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s", timeout)
}

// TestPluginReporterEventsSpooledAndReplayed（验收：队列满/上传失败时
// OOM 等关键事件进入磁盘 spool 并在控制面恢复后补发，原始时间戳不丢）。
func TestPluginReporterEventsSpooledAndReplayed(t *testing.T) {
	// replay 周期在构造 reporter 前设置（构造时读取一次）。
	oldInterval := telemetryReplayInterval
	telemetryReplayInterval = 30 * time.Millisecond
	defer func() { telemetryReplayInterval = oldInterval }()

	// reporter 的后台 goroutine 必须随用例结束而停：用可取消 ctx，
	// 否则它会在用例返回后继续向已删除的临时目录写 spool 文件，
	// 表现为 TempDir 清理失败（directory not empty），并与后续用例抢 CPU。
	//
	// 顺序要点：t.Cleanup 是 LIFO 执行，所以 cancel 必须注册在
	// t.TempDir() 之后——否则临时目录先被删除，goroutine 才停。
	dir := filepath.Join(t.TempDir(), "spool")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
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
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true,"rows":1}}`))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	reporter := NewPluginReporter(ctx, client, func() uint64 { return 7 }, logx.Nop(),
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
	// 本用例要处理 512+ 条事件（逐条上传失败 → 逐条落盘 → 再逐条补发），
	// 2s 的固定预算在并行负载下会假失败，按工作量给足余量。
	waitForWithin(t, 60*time.Second, func() bool {
		st := reporter.Stats()
		spooled := st.Spooled[string(tierEvents)]["queue_overflow"] + st.Spooled[string(tierEvents)]["upload_failed"]
		return spooled > 0 && st.Dropped[string(tierEvents)]["spool_write_failed"] == 0
	})
	if items, _ := reporter.spool.backlog(); items == 0 {
		t.Fatalf("no events spooled")
	}
	// 内存队列最终清空（全部上传失败转落盘）。
	waitForWithin(t, 60*time.Second, func() bool { return len(reporter.eventQ) == 0 })

	// 阶段二：控制面恢复 → spool 积压被补发，文件清空。
	healthy.Store(true)
	waitForWithin(t, 60*time.Second, func() bool {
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
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true,"rows":1}}`))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	spoolCtx, spoolCancel := context.WithCancel(context.Background())
	t.Cleanup(spoolCancel)
	reporter := NewPluginReporter(spoolCtx, client, func() uint64 { return 7 }, logx.Nop(),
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
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true,"rows":1}}`))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	metricsCtx, metricsCancel := context.WithCancel(context.Background())
	t.Cleanup(metricsCancel)
	reporter := NewPluginReporter(metricsCtx, client, func() uint64 { return 9 }, logx.Nop(), TelemetryOptions{})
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

// --- #42：telemetry spool 容量口径、淘汰计数、水位、保留期与降级 ---

// TestTelemetrySpool_EvictedCounter 验证容量淘汰计入 evicted_total 并
// 按层级细分（#42：驱逐有计数器随心跳上报）。
func TestTelemetrySpool_EvictedCounter(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	spool, err := newTelemetrySpool(dir, TelemetrySpoolLimits{MaxBytes: 1024}, nil)
	if err != nil {
		t.Fatalf("new spool: %v", err)
	}
	for i := 0; i < 10; i++ {
		if err := spool.push(tierEvents, bytes.Repeat([]byte{byte(i)}, 300), uint64(i)); err != nil {
			t.Fatalf("push %d: %v", i, err)
		}
	}
	_, _, evicted, byTier, _ := spool.snapshot()
	if evicted == 0 {
		t.Fatal("evicted should be > 0 after hitting cap")
	}
	if byTier[string(tierEvents)] != evicted {
		t.Fatalf("evicted_by_tier = %v, want events=%d", byTier, evicted)
	}
	if evicted != byTier[string(tierEvents)] {
		t.Fatalf("evicted total %d != events tier %d", evicted, byTier[string(tierEvents)])
	}
}

// TestTelemetrySpool_Watermark 验证水位：用量达上限 80% 时 snapshot 的
// watermark 置位并打 warn 日志（#42 水位告警）。
func TestTelemetrySpool_Watermark(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	cap, log := newSpoolCaptureLogger()
	spool, err := newTelemetrySpool(dir, TelemetrySpoolLimits{MaxBytes: 1000}, log)
	if err != nil {
		t.Fatalf("new spool: %v", err)
	}
	// 700/1000 = 70% < 80%。
	if err := spool.push(tierEvents, bytes.Repeat([]byte("x"), 700), 1); err != nil {
		t.Fatalf("push: %v", err)
	}
	if _, _, _, _, wm := spool.snapshot(); wm {
		t.Fatal("watermark should be false at 70%")
	}
	// 700+300 = 1000/1000 → 触发淘汰后再算：先推 300 会淘汰 700 那条，
	// 用量回到 300。改用两次 400：400 → 800(80%) 触发。
	if err := spool.push(tierEvents, bytes.Repeat([]byte("y"), 100), 2); err != nil {
		t.Fatalf("push: %v", err)
	}
	// 当前 800/1000 = 80% → watermark。
	if _, _, _, _, wm := spool.snapshot(); !wm {
		t.Fatal("watermark should be true at 80%")
	}
	if !cap.has("telemetry spool watermark reached") {
		t.Fatal("watermark warn log missing")
	}
}

// TestTelemetrySpool_RetentionSweep 验证保留期：超期文件在下一次 push
// 前被清除并计入 evicted（#42 保留期口径）。
func TestTelemetrySpool_RetentionSweep(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	spool, err := newTelemetrySpool(dir, TelemetrySpoolLimits{RetainSec: 1}, nil)
	if err != nil {
		t.Fatalf("new spool: %v", err)
	}
	if err := spool.push(tierEvents, []byte("stale"), 1); err != nil {
		t.Fatalf("push: %v", err)
	}
	// 拨回 2 小时前（文件名前缀即 unix 纳秒）。
	files, _ := listSpoolFiles(spool.tierDir(tierEvents))
	if len(files) != 1 {
		t.Fatalf("files = %d, want 1", len(files))
	}
	backdateSpoolFile(t, files[0], -2*time.Hour)

	if err := spool.push(tierEvents, []byte("fresh"), 2); err != nil {
		t.Fatalf("push: %v", err)
	}
	files, _ = listSpoolFiles(spool.tierDir(tierEvents))
	if len(files) != 1 {
		t.Fatalf("files after sweep = %d, want 1", len(files))
	}
	_, _, evicted, _, _ := spool.snapshot()
	if evicted != 1 {
		t.Fatalf("evicted = %d, want 1 (retention)", evicted)
	}
}

// TestTelemetrySpool_EntryCap 验证条数上限（max_entries，0=不限）。
func TestTelemetrySpool_EntryCap(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	spool, err := newTelemetrySpool(dir, TelemetrySpoolLimits{MaxBytes: 1 << 20, MaxEntries: 3}, nil)
	if err != nil {
		t.Fatalf("new spool: %v", err)
	}
	for i := 0; i < 6; i++ {
		if err := spool.push(tierEvents, []byte("entry"), uint64(i)); err != nil {
			t.Fatalf("push %d: %v", i, err)
		}
	}
	if _, entries, _, _, _ := spool.snapshot(); entries > 3 {
		t.Fatalf("entries = %d, want <= 3", entries)
	}
}

// TestPluginReporter_DegradedExplicit 验证目录不可创建时降级被显式
// 上报：PersistenceStats 的 degraded=true 且随心跳字段带出（#42 验收：
// 降级绝不静默）。
func TestPluginReporter_DegradedExplicit(t *testing.T) {
	// 用一个普通文件当父目录 → MkdirAll 必失败。
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	badDir := filepath.Join(blocker, "spool")

	degradedCtx, degradedCancel := context.WithCancel(context.Background())
	t.Cleanup(degradedCancel)
	reporter := NewPluginReporter(degradedCtx, nil, func() uint64 { return 7 }, logx.Nop(),
		TelemetryOptions{SpoolDir: badDir})
	t.Cleanup(func() { heartbeat.UnregisterStats(heartbeat.MechanismTelemetrySpool) })

	st := reporter.PersistenceStats()
	if st.Mechanism != heartbeat.MechanismTelemetrySpool {
		t.Fatalf("mechanism = %q", st.Mechanism)
	}
	if !st.Degraded {
		t.Fatal("degraded must be true when spool dir is uncreatable")
	}
	// 心跳载荷里能查到 degraded 状态。
	fields := heartbeat.Fields()
	raw, _ := json.Marshal(fields["persistence_stats"])
	if !strings.Contains(string(raw), `"degraded":true`) {
		t.Fatalf("heartbeat payload missing degraded=true: %s", raw)
	}
}

// TestPluginReporter_SpoolStatsRegistered 验证正常构造时 telemetry_spool
// 统计源注册且 limit 来自配置（#42 上限集中配置）。
func TestPluginReporter_SpoolStatsRegistered(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	statsCtx, statsCancel := context.WithCancel(context.Background())
	t.Cleanup(statsCancel)
	reporter := NewPluginReporter(statsCtx, nil, func() uint64 { return 7 }, logx.Nop(),
		TelemetryOptions{
			SpoolDir:    dir,
			SpoolLimits: TelemetrySpoolLimits{MaxBytes: 4096, MaxEntries: 100, RetainSec: 60},
		})
	t.Cleanup(func() { heartbeat.UnregisterStats(heartbeat.MechanismTelemetrySpool) })

	st := reporter.PersistenceStats()
	if st.Degraded {
		t.Fatal("degraded should be false with valid dir")
	}
	if st.LimitBytes != 4096 || st.LimitEntries != 100 || st.RetainSec != 60 {
		t.Fatalf("limits = %+v", st)
	}
}

// backdateSpoolFile 把 spool 文件的 mtime 与文件名时间戳拨回 delta。
func backdateSpoolFile(t *testing.T, path string, delta time.Duration) {
	t.Helper()
	when := time.Now().Add(delta)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	base := filepath.Base(path)
	// 名字形如 <ns>-<taskid>.payload，前缀即时间戳。
	idx := strings.IndexByte(base, '-')
	if idx <= 0 {
		t.Fatalf("bad spool name: %s", base)
	}
	newName := fmt.Sprintf("%020d-%s", when.UnixNano(), base[idx+1:])
	if err := os.Rename(path, filepath.Join(filepath.Dir(path), newName)); err != nil {
		t.Fatalf("rename: %v", err)
	}
}

// spoolCaptureHandler 把日志行收进内存（断言水位 warn 用）。
type spoolCaptureHandler struct {
	mu    sync.Mutex
	lines []string
}

func (h *spoolCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *spoolCaptureHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.lines = append(h.lines, r.Message)
	h.mu.Unlock()
	return nil
}

func (h *spoolCaptureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *spoolCaptureHandler) WithGroup(string) slog.Handler      { return h }

func (h *spoolCaptureHandler) has(substr string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, line := range h.lines {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

func newSpoolCaptureLogger() (*spoolCaptureHandler, logx.Logger) {
	h := &spoolCaptureHandler{}
	return h, logx.NewSlogLogger("spool-test", logx.WithHandler(h), logx.WithLevel(logx.LevelWarn))
}

// TestDecodePluginDataTypeFast（#122）：前缀快扫与整包解析对全量枚举
// 取值一致；头部较大（>16KB attr）时回落整包，结果同样正确。
func TestDecodePluginDataTypeFast(t *testing.T) {
	cases := []agent.DataType{
		agent.DataType_TMMetricsType,
		agent.DataType_TMTracesType,
		agent.DataType_TMLogsType,
		agent.DataType_TMByteType,
		agent.DataType_TMTsByteType,
		agent.DataType_OTLPLogsType,
		dataTypeBPFHistogram,
		dataTypeBPFKernelEvent,
		dataTypeRelayOpenEvent,
	}
	for _, dt := range cases {
		pd := &agent.PluginData{
			Name:     "plg",
			Version:  "1",
			DataType: dt,
			Data:     [][]byte{[]byte("payload")},
		}
		raw, err := proto.Marshal(pd)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var buf bytes.Buffer
		zw := zlib.NewWriter(&buf)
		if _, err := zw.Write(raw); err != nil {
			t.Fatalf("compress: %v", err)
		}
		_ = zw.Close()
		fast, ok := decodePluginDataTypeFast(buf.Bytes())
		if !ok || fast != dt {
			t.Errorf("fast = %v (ok=%v), want %v", fast, ok, dt)
		}
		if got := decodePluginDataType(buf.Bytes()); got != dt {
			t.Errorf("classify decode = %v, want %v", got, dt)
		}
	}

	// 头部超窗口（attr ~17KB）：快扫截断回落整包，分类结果不受影响。
	bigAttr := strings.Repeat("k", 32)
	attr := make(map[string]string, 512)
	for i := 0; i < 512; i++ {
		attr[bigAttr+strconv.Itoa(i)] = bigAttr
	}
	pd := &agent.PluginData{
		Name: "plg", Version: "1", Attr: attr,
		DataType: dataTypeBPFKernelEvent,
		Data:     [][]byte{[]byte("x")},
	}
	raw, err := proto.Marshal(pd)
	if err != nil {
		t.Fatalf("marshal big: %v", err)
	}
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	if got := decodePluginDataType(buf.Bytes()); got != dataTypeBPFKernelEvent {
		t.Fatalf("big-header decode = %v, want %v", got, dataTypeBPFKernelEvent)
	}
}
