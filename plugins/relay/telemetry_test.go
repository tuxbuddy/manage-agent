package main

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
	"github.com/tuxbuddy/manage-agent/plugins/relay/relay"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// readSDKFrame 读取 64 字节插件名 + 4 字节大端长度 + 载荷（与 SDK 线格式一致）。
func readSDKFrame(conn net.Conn) (string, []byte, error) {
	nameBuf := make([]byte, sdk.PluginNameLen)
	if _, err := io.ReadFull(conn, nameBuf); err != nil {
		return "", nil, err
	}
	lenBuf := make([]byte, 4)
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		return "", nil, err
	}
	body := make([]byte, binary.BigEndian.Uint32(lenBuf))
	if _, err := io.ReadFull(conn, body); err != nil {
		return "", nil, err
	}
	return strings.TrimRight(string(nameBuf), "\x00"), body, nil
}

func writeSDKFrame(conn net.Conn, name string, payload []byte) error {
	buf := make([]byte, sdk.PluginNameLen+4+len(payload))
	copy(buf[:sdk.PluginNameLen], name)
	binary.BigEndian.PutUint32(buf[sdk.PluginNameLen:sdk.PluginNameLen+4], uint32(len(payload)))
	copy(buf[sdk.PluginNameLen+4:], payload)
	_, err := conn.Write(buf)
	return err
}

// startFakeSDKAgent 起一个 unix socket 假 agent：应答 SDK 握手，解压并解出
// PluginData 里的 MetricsData，送入 channel。
func startFakeSDKAgent(t *testing.T) (sock string, got <-chan *agent.MetricsData, accepts *int32) {
	t.Helper()
	dir, err := os.MkdirTemp("", "rtel")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock = filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ch := make(chan *agent.MetricsData, 16)
	var count int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt32(&count, 1)
			go func(c net.Conn) {
				defer c.Close()
				name, _, err := readSDKFrame(c)
				if err != nil || name != sdk.HandshakeMarker {
					return
				}
				ack, _ := json.Marshal(sdk.HandshakeResponse{
					OK: true, NegotiatedVersion: sdk.SDKVersion,
					MinSupported: sdk.MinSupportedSDKVersion, MaxSupported: sdk.MaxSupportedSDKVersion,
				})
				if err := writeSDKFrame(c, sdk.HandshakeMarker, ack); err != nil {
					return
				}
				for {
					frameName, body, err := readSDKFrame(c)
					if err != nil {
						return
					}
					if frameName != PluginName {
						continue
					}
					zr, err := zlib.NewReader(bytes.NewReader(body))
					if err != nil {
						return
					}
					raw, err := io.ReadAll(zr)
					_ = zr.Close()
					if err != nil {
						return
					}
					var pd agent.PluginData
					if err := proto.Unmarshal(raw, &pd); err != nil {
						return
					}
					for _, blob := range pd.Data {
						var md agent.MetricsData
						if err := proto.Unmarshal(blob, &md); err != nil {
							return
						}
						ch <- &md
					}
				}
			}(conn)
		}
	}()
	return sock, ch, &count
}

func sampleStats() relay.Stats {
	return relay.Stats{
		NodeID: "/a/b", Children: 2, HasParent: true,
		ActiveStreams: 3, StreamsTotal: 5, DialFailures: 1, Reconnects: 2,
		Failovers: 3, ActiveUplinkPriority: 1, ActiveUplinkAddr: "127.0.0.1:19443",
		ThrottleEvents: 5, IdleTimeouts: 2,
		BytesRx: 100, BytesTx: 200,
		OpenResults: map[string]int64{relay.OpenResultOK: 4, relay.ErrCodeDenied: 1},
	}
}

func metricsByName(metrics []*agent.Metric) map[string][]*agent.Metric {
	out := map[string][]*agent.Metric{}
	for _, m := range metrics {
		out[m.Name] = append(out[m.Name], m)
	}
	return out
}

func metricValue(t *testing.T, m *agent.Metric) float64 {
	t.Helper()
	if m.NumValue == nil {
		t.Fatalf("metric %s has nil NumValue", m.Name)
	}
	return *m.NumValue
}

// 默认关零开销：telemetry.enabled=false 时不建 reporter/goroutine，不触发 SDK 连接。
func TestTelemetryDisabledZeroSideEffects(t *testing.T) {
	sock, _, accepts := startFakeSDKAgent(t)
	orig := sdk.SocketPath
	sdk.SocketPath = sock
	t.Cleanup(func() { sdk.SocketPath = orig })

	statsCalls := 0
	cfg := config.Config{Telemetry: config.Telemetry{Enabled: false}}
	if err := startTelemetry(context.Background(), cfg, func() relay.Stats {
		statsCalls++
		return relay.Stats{}
	}, testLogger()); err != nil {
		t.Fatalf("startTelemetry disabled: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if n := atomic.LoadInt32(accepts); n != 0 {
		t.Fatalf("disabled telemetry opened %d SDK connections, want 0", n)
	}
	if statsCalls != 0 {
		t.Fatalf("disabled telemetry called stats %d times, want 0", statsCalls)
	}
}

// 开启后走真实 SDK 握手 + 指标帧推送，且按周期重复。
func TestTelemetryEnabledPushesViaSDK(t *testing.T) {
	sock, got, accepts := startFakeSDKAgent(t)
	orig := sdk.SocketPath
	sdk.SocketPath = sock
	t.Cleanup(func() { sdk.SocketPath = orig })

	cfg := config.Config{Telemetry: config.Telemetry{Enabled: true, PushInterval: "40ms"}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stats := sampleStats()
	if err := startTelemetry(ctx, cfg, func() relay.Stats { return stats }, testLogger()); err != nil {
		t.Fatalf("startTelemetry enabled: %v", err)
	}

	readOne := func() *agent.MetricsData {
		t.Helper()
		select {
		case md := <-got:
			return md
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for telemetry MetricsData")
			return nil
		}
	}
	md := readOne()
	if len(md.Groups) != 1 || md.Groups[0].Name != PluginName {
		t.Fatalf("metric groups = %+v, want single %q group", md.Groups, PluginName)
	}
	byName := metricsByName(md.Groups[0].Metrics)
	if len(byName) != 13 || len(md.Groups[0].Metrics) != 21 {
		t.Fatalf("metrics = %d entries / %d unique names, want 21 / 13", len(md.Groups[0].Metrics), len(byName))
	}
	if v := metricValue(t, byName[MetricParentConnected][0]); v != 1 {
		t.Errorf("parent_connected = %v, want 1", v)
	}
	if v := metricValue(t, byName[MetricChildren][0]); v != 2 {
		t.Errorf("children = %v, want 2", v)
	}
	if v := metricValue(t, byName[MetricBytesRxTotal][0]); v != 100 {
		t.Errorf("bytes_rx = %v, want 100", v)
	}
	if v := metricValue(t, byName[MetricFailovers][0]); v != 3 {
		t.Errorf("failovers_total = %v, want 3", v)
	}
	if v := metricValue(t, byName[MetricActiveUplinkPriority][0]); v != 1 {
		t.Errorf("active_uplink_priority = %v, want 1", v)
	}
	if v := metricValue(t, byName[MetricThrottleEvents][0]); v != 5 {
		t.Errorf("throttle_events_total = %v, want 5", v)
	}
	if v := metricValue(t, byName[MetricIdleTimeouts][0]); v != 2 {
		t.Errorf("idle_timeouts_total = %v, want 2", v)
	}
	openResults := byName[MetricOpenTotal]
	if len(openResults) != len(relay.OpenResultCodes()) {
		t.Fatalf("open_total series = %d, want %d", len(openResults), len(relay.OpenResultCodes()))
	}
	gotResults := map[string]float64{}
	for _, m := range openResults {
		if len(m.Tags) != 1 {
			t.Errorf("open_total tags = %v, want only result", m.Tags)
		}
		gotResults[m.Tags["result"]] = metricValue(t, m)
	}
	wantResults := map[string]float64{"ok": 4, "denied": 1, "no_route": 0, "unreachable": 0, "deadline": 0, "loop": 0, "busy": 0, "bad_request": 0, "e2e_failed": 0}
	for code, want := range wantResults {
		if gotResults[code] != want {
			t.Errorf("open_total{result=%s} = %v, want %v", code, gotResults[code], want)
		}
	}
	// 周期推送：等待第二帧。
	_ = readOne()
	if atomic.LoadInt32(accepts) < 1 {
		t.Fatal("expected fake SDK agent to accept at least one connection")
	}
	cancel()
	// 等上报 goroutine 退出后再由 Cleanup 恢复全局 SocketPath，避免测试竞态。
	time.Sleep(50 * time.Millisecond)
}

// 字典漂移门：emitted 指标名与 docs/metrics-help.csv 的 relay 分组双向一致，且指标标签严格有界。
func TestRelayMetricsDictionaryAndBoundedLabels(t *testing.T) {
	metrics := buildRelayMetrics(sampleStats(), 123)
	emitted := map[string]bool{}
	for _, m := range metrics {
		emitted[m.Name] = true
		switch m.Name {
		case MetricOpenTotal:
			if _, ok := m.Tags["result"]; !ok || len(m.Tags) != 1 {
				t.Errorf("open_total tags must be exactly {result}: %v", m.Tags)
			}
		default:
			if len(m.Tags) != 0 {
				t.Errorf("metric %s must not carry tags (high-cardinality guard): %v", m.Name, m.Tags)
			}
		}
	}
	for _, code := range relay.OpenResultCodes() {
		if code != "ok" && strings.TrimSpace(code) == "" {
			t.Errorf("empty result code in bounded set")
		}
	}

	dict := loadRelayDictionary(t)
	for name := range emitted {
		if !dict[name] {
			t.Errorf("emitted metric %q missing from docs/metrics-help.csv (dictionary drift)", name)
		}
	}
	for name := range dict {
		if !emitted[name] {
			t.Errorf("dictionary row %q never emitted by relay telemetry", name)
		}
	}
	if len(dict) == 0 {
		t.Fatal("no relay rows in docs/metrics-help.csv")
	}
}

func loadRelayDictionary(t *testing.T) map[string]bool {
	t.Helper()
	f, err := os.Open("../../docs/metrics-help.csv")
	if err != nil {
		t.Fatalf("open dictionary: %v", err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil || len(rows) == 0 {
		t.Fatalf("parse dictionary: %v", err)
	}
	wantHeader := []string{"metric", "category", "type", "scope", "unit", "help", "description_zh", "source", "reference", "name_zh", "group_name", "group_ch_name"}
	if strings.Join(rows[0], ",") != strings.Join(wantHeader, ",") {
		t.Fatalf("dictionary header = %v, want %v", rows[0], wantHeader)
	}
	idx := map[string]int{}
	for i, h := range rows[0] {
		idx[h] = i
	}
	out := map[string]bool{}
	for line, row := range rows[1:] {
		if len(row) != len(wantHeader) {
			t.Fatalf("line %d: %d cols, want %d", line+2, len(row), len(wantHeader))
		}
		if row[idx["group_name"]] != "relay" {
			continue
		}
		for _, col := range []string{"category", "type", "scope", "unit", "help", "description_zh", "name_zh", "group_ch_name"} {
			if row[idx[col]] == "" {
				t.Errorf("relay row %q missing column %s", row[idx["metric"]], col)
			}
		}
		name := row[idx["metric"]]
		if out[name] {
			t.Errorf("duplicate relay dictionary row %q", name)
		}
		out[name] = true
	}
	return out
}
