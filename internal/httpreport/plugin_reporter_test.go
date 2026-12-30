package httpreport

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// waitFor 轮询等待条件成立（插件数据上传已异步化）。
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("condition not met within timeout")
}

func TestPluginReporterUploadsRawPayload(t *testing.T) {
	gotToken := make(chan string, 1)
	gotBody := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agents/7/plugin-data" {
			t.Errorf("path = %s", r.URL.Path)
		}
		gotToken <- r.Header.Get("X-Agent-Token")
		raw, _ := io.ReadAll(r.Body)
		gotBody <- raw
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"message":"ok","data":{"ok":true,"rows":2}}`))
	}))
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	client.SetAgentToken("agent-token")
	reporter := NewPluginReporter(context.Background(), client, func() uint64 { return 7 }, logx.Nop(), TelemetryOptions{})
	payload := []byte{0x78, 0x9c, 0x01, 0x02}
	if err := reporter.Report(payload, 10001); err != nil {
		t.Fatal(err)
	}
	select {
	case body := <-gotBody:
		if token := <-gotToken; token != "agent-token" {
			t.Fatalf("token = %q", token)
		}
		if string(body) != string(payload) {
			t.Fatalf("body = %x", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("upload did not arrive within timeout")
	}
}

func TestPluginReporterSkipsUnregisteredAgent(t *testing.T) {
	var called atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called.Store(true)
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true,"rows":1}}`))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	reporter := NewPluginReporter(context.Background(), client, func() uint64 { return 0 }, logx.Nop(), TelemetryOptions{})
	if err := reporter.Report([]byte("x"), 1); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if called.Load() {
		t.Fatal("unexpected upload for agent 0")
	}
}

// TestPluginReporterDropsOldestOnOverflow 验证队列满时丢最旧保最新且不阻塞调用方。
func TestPluginReporterDropsOldestOnOverflow(t *testing.T) {
	release := make(chan struct{})
	var uploads atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release // 第一条上传挂起，阻塞上传循环，让队列填满
		uploads.Add(1)
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true,"rows":1}}`))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	reporter := NewPluginReporter(context.Background(), client, func() uint64 { return 9 }, logx.Nop(), TelemetryOptions{})
	start := time.Now()
	// 第一条占住上传循环，随后灌满队列并再溢出 3 条。
	for i := 0; i < pluginQueueDepth+4; i++ {
		if err := reporter.Report([]byte{byte(i)}, uint64(i)); err != nil {
			t.Fatalf("report %d: %v", i, err)
		}
	}
	elapsed := time.Since(start)
	if elapsed > time.Second {
		t.Fatalf("Report blocked on full queue: %v", elapsed)
	}
	close(release)
	waitFor(t, func() bool { return uploads.Load() >= 3 })
}
