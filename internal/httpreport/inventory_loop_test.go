// inventory_loop_test.go 清单循环采集/上传解耦的回归（#118）：上传失败只
// 重试上传不整轮重采集；成功后落回常规采集周期；采集命令超时按项降级。
package httpreport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// TestInventoryLoopRetriesUploadOnly 复现 #118：上传连续失败期间采集函数
// 只执行一次（旧实现每 30 秒整轮重采集 rpm -qa ×2）；上传成功后按常规
// 周期回到下一次采集。
func TestInventoryLoopRetriesUploadOnly(t *testing.T) {
	var mu sync.Mutex
	var uploads, collects int
	failUploads := 3
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/inventory", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		uploads++
		bad := uploads <= failUploads
		mu.Unlock()
		if bad {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"code":500,"message":"server error"}`))
			return
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	// 常规采集间隔取 10s：uploadInventory 内部是 3 次尝试 × 1s 线性延迟，
	// 一次调用最长 ~3s；间隔必须盖过整个失败窗口才能严格断言「失败期间
	// 只采集一次」。重试退避压到 20ms 只留节奏感。
	go func() {
		runInventoryCollectorLoop(ctx, client, func() uint64 { return 7 },
			10*time.Second, 20*time.Millisecond, logx.Nop(),
			func() Inventory {
				mu.Lock()
				collects++
				mu.Unlock()
				return Inventory{OSKernel: "test"}
			})
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })

	// 上传失败 3 次 + 第 4 次成功的窗口内，采集必须只发生 1 次
	//（旧实现是「采集 → 失败 → 30s → 再整轮采集」）。
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		u := uploads
		mu.Unlock()
		if u >= 4 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	u, c := uploads, collects
	mu.Unlock()
	if u < 4 {
		t.Fatalf("expected >=4 upload attempts, got %d", u)
	}
	if c != 1 {
		t.Fatalf("expected exactly 1 collect during failed uploads, got %d", c)
	}

	// 成功后：下一次采集落在常规周期（间隔 10s 到期）。
	deadline = time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		c = collects
		mu.Unlock()
		if c >= 2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	c = collects
	mu.Unlock()
	t.Fatalf("no re-collect within one regular interval after success (collects=%d)", c)
}

// TestInventoryLoopRecollectsWhenIntervalElapsesWhileFailing 上传持续失败时，
// 常规采集间隔到期也要重新采集（旧数据不能无限期复用）。
func TestInventoryLoopRecollectsWhenIntervalElapsesWhileFailing(t *testing.T) {
	var mu sync.Mutex
	var uploads, collects int
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/inventory", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		uploads++
		mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"code":503,"message":"unavailable"}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		runInventoryCollectorLoop(ctx, client, func() uint64 { return 7 },
			300*time.Millisecond, 50*time.Millisecond, logx.Nop(),
			func() Inventory {
				mu.Lock()
				collects++
				mu.Unlock()
				return Inventory{}
			})
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })

	// 间隔 300ms + 重试 50ms：1s 内至少经历两次常规采集点。
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		u, c := uploads, collects
		mu.Unlock()
		if c >= 2 && u >= 3 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	t.Fatalf("collects=%d uploads=%d, want re-collect after interval elapsed while failing", collects, uploads)
}

// TestInventoryExecTimeout 采集命令超时：挂住的命令在超时后返回错误
// （调用方按既有口径把该项降级 unsupported），不影响整轮采集。
func TestInventoryExecTimeout(t *testing.T) {
	start := time.Now()
	if _, err := inventoryExecOutputWithTimeout(150*time.Millisecond, "sleep", "5"); err == nil {
		t.Fatal("expected timeout error for hanging command")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("timeout took %v, want ~150ms", elapsed)
	}
	out, err := inventoryExecOutputWithTimeout(5*time.Second, "echo", "ok")
	if err != nil || string(out) != "ok\n" {
		t.Fatalf("normal command failed: out=%q err=%v", out, err)
	}
}
