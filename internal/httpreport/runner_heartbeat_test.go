// runner_heartbeat_test.go 心跳与退出的解耦回归（#120）：控制面挂死时
// SIGTERM（quit）后 Run 必须立即返回，心跳/重注册 goroutine 不泄漏。
package httpreport

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// TestRun_QuitNotBlockedByStuckHeartbeat 复现 #120：心跳挂在 select 主循环里
// 同步执行时，控制面挂死（handler 不返回）会让 quit 后的退出处理最多等一个
// 30s 客户端超时。修复后心跳在独立 goroutine（ctx 取自 runCtx），
// quit → cancelRun 立即中止在途请求，Run 1s 内返回且无 goroutine 泄漏。
func TestRun_QuitNotBlockedByStuckHeartbeat(t *testing.T) {
	dataDir := t.TempDir()
	statePath := filepath.Join(dataDir, "http-agent-state.json")
	if err := saveState(statePath, State{AgentID: 21, AgentToken: "tok"}); err != nil {
		t.Fatalf("write state: %v", err)
	}

	block := make(chan struct{}) // 关闭 = 释放挂死的 handler
	var heartbeats atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			heartbeats.Add(1)
			<-block // 控制面挂死：请求不返回
		case strings.Contains(r.URL.Path, "/repository-configs"):
			_, _ = w.Write([]byte(`{"code":0,"data":{"list":[]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	defer close(block)

	cfg := config.ControlPlaneConfig{
		BaseURL:              server.URL,
		PluginSocket:         filepath.Join(dataDir, "chan.sock"),
		HeartbeatIntervalSec: 60,
	}
	quit := make(chan struct{})
	runDone := make(chan error, 1)
	go func() {
		runDone <- Run(quit, cfg, &config.Config{}, dataDir, "test", logx.Nop(), nil, nil)
	}()

	// 等 handler 真正进入挂死的心跳（Add 在阻塞读之前完成）。
	waitForSignal(t, func() bool { return heartbeats.Load() >= 1 }, "heartbeat never started")

	close(quit)
	start := time.Now()
	select {
	case <-runDone:
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("Run returned after %v, want <1s when control plane hangs", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return within 3s of quit")
	}

	// 心跳 goroutine 不泄漏：Run 返回后 2s 内不再存在带 Run 栈帧的 goroutine
	//（Run 内部匿名 goroutine 的栈都含 "httpreport.Run" 前缀）。
	deadline := time.Now().Add(2 * time.Second)
	for {
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		if !strings.Contains(string(buf[:n]), "httpreport.Run") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("heartbeat goroutine leaked after Run returned")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A heartbeat rejected before dispatch must not wait an entire 60s reporting
// period. A second refusal must not turn into a fast retry loop.
func TestRun_HeartbeatRefusalRecovery(t *testing.T) {
	dir := t.TempDir()
	if err := saveState(filepath.Join(dir, "http-agent-state.json"), State{AgentID: 21, AgentToken: "tok"}); err != nil {
		t.Fatal(err)
	}
	arrivals := make(chan time.Time, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			select {
			case arrivals <- time.Now():
			default:
			}
			w.Header().Set("Retry-After", "1")
			w.Header().Set("X-Manage-Heartbeat", "refused")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"code":1007,"message":"temporarily busy"}`))
		case strings.Contains(r.URL.Path, "/repository-configs"):
			_, _ = w.Write([]byte(`{"code":0,"data":{"list":[]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cfg := config.ControlPlaneConfig{BaseURL: srv.URL, PluginSocket: filepath.Join(dir, "chan.sock"), HeartbeatIntervalSec: 60}
	quit := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- Run(quit, cfg, &config.Config{}, dir, "test", logx.Nop(), nil, nil) }()
	defer func() {
		close(quit)
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("heartbeat did not stop")
		}
	}()
	arrival := func(why string) time.Time {
		t.Helper()
		select {
		case when := <-arrivals:
			return when
		case <-time.After(5 * time.Second):
			t.Fatal(why)
		}
		return time.Time{}
	}
	first := arrival("first heartbeat not sent")
	second := arrival("explicit refusal did not trigger a fresh heartbeat")
	if second.Sub(first) < time.Second {
		t.Fatal("sent before Retry-After")
	}
	select {
	case <-arrivals:
		t.Fatal("second refusal triggered another immediate attempt")
	case <-time.After(2 * time.Second):
	}
}
