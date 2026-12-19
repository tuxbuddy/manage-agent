package httpreport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// TestUploadInventoryUsesRefreshedIdentityAfterReRegister 覆盖 #108：
// 401 自愈重注册并发更新 agent identity 后，inventory 的重试必须重新读取
// 当前 agentID（而不是沿用捕获的旧 id），否则所有重试都打在旧路径上 401。
func TestUploadInventoryUsesRefreshedIdentityAfterReRegister(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/26/inventory", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, "/api/v1/agents/26/inventory")
		mu.Unlock()
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":1002,"message":"invalid agent token"}`))
	})
	mux.HandleFunc("/api/v1/agents/1/inventory", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, "/api/v1/agents/1/inventory")
		mu.Unlock()
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL, AgentToken: "new-token"})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	// 首次尝试用旧 id 26（401）；401 触发自愈重注册后 identity 更新为 1。
	var current atomic.Uint64
	current.Store(26)
	inventory := Inventory{OSKernel: "6.6.0", CPUCount: 4}
	started := time.Now()
	done := make(chan bool, 1)
	go func() {
		done <- uploadInventory(context.Background(), client, func() uint64 {
			id := current.Load()
			if id == 26 {
				// 第一次请求（旧 id）之后模拟重注册完成。
				current.Store(1)
			}
			return id
		}, inventory, started, logx.Nop())
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("uploadInventory returned false; expected retry with refreshed id to succeed")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("uploadInventory timed out")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) < 2 || paths[0] != "/api/v1/agents/26/inventory" || paths[len(paths)-1] != "/api/v1/agents/1/inventory" {
		t.Fatalf("request paths = %v, want old-id 401 then refreshed-id 200", paths)
	}
}

// TestUploadInventoryFailsAfterAllAttempts 验证始终 401 时返回 false，
// 供外层循环走短重试（30s）而不是空等下一个 6h 周期。
func TestUploadInventoryFailsAfterAllAttempts(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":1002,"message":"invalid agent token"}`))
	}))
	defer srv.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL, AgentToken: "tok"})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	ok := uploadInventory(context.Background(), client, func() uint64 { return 0 }, Inventory{}, time.Now(), logx.Nop())
	if ok {
		t.Fatal("uploadInventory should return false when identity is not ready")
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("requests = %d, want 0 when agentID()==0", got)
	}
	// 再用非零 id 跑满 3 次失败，验证返回 false。
	ok = uploadInventory(context.Background(), client, func() uint64 { return 9 }, Inventory{}, time.Now(), logx.Nop())
	if ok {
		t.Fatal("uploadInventory should return false after all attempts fail")
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("requests = %d, want 3", got)
	}
}
