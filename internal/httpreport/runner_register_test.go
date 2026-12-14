package httpreport

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// TestRun_HeartbeatNotBlockedByRejectedRegister 是 manage-agent#67 的回归：
// 合法身份 + register_token + 无客户端证书 + 控制面拒绝共享注册（release 模式
// onetime-only 403）时，启动期的补注册（换证书）不得阻塞身份恢复与心跳——
// 旧实现把 registerWithBackoff 阻塞在心跳之前，agent 重启即卡死：last_seen
// 冻结、节点静默 offline（自升级/事件补报是独立协程，反而不受影响）。
func TestRun_HeartbeatNotBlockedByRejectedRegister(t *testing.T) {
	var mu sync.Mutex
	var heartbeats, registers int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/agents/register"):
			mu.Lock()
			registers++
			mu.Unlock()
			// 复刻 release 模式控制面的拒绝文案（RequireAgentAuth onetime-only 分支）。
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("{\"code\":1003,\"data\":null,\"message\":\"shared register token is disabled; use a one-time register token\"}"))
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			mu.Lock()
			heartbeats++
			mu.Unlock()
			_, _ = w.Write([]byte("{\"code\":0,\"message\":\"success\"}"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	statePath := filepath.Join(dataDir, "http-agent-state.json")
	if err := os.WriteFile(statePath, []byte("{\"agent_id\":21,\"agent_token\":\"tok_existing\"}"), 0o600); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	cfg := config.ControlPlaneConfig{
		Enabled:              true,
		BaseURL:              srv.URL,
		RegisterToken:        "shared-token-under-onetime-only",
		StateFile:            statePath,
		HeartbeatIntervalSec: 1,
		PluginSocket:         filepath.Join(dataDir, "chan.sock"),
	}

	quit := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- Run(quit, cfg, nil, dataDir, "test", logx.Nop(), nil, nil)
	}()

	// 心跳必须在数秒内到达：旧实现会卡在注册退避里，永远走不到 heartbeat()。
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		hb, reg := heartbeats, registers
		mu.Unlock()
		if hb > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("heartbeat never arrived within 5s (register attempts=%d) — #67 deadlock reproduced", reg)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 补注册仍在后台进行（换证书的急取语义保留在后台路径）。
	regDeadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		reg := registers
		mu.Unlock()
		if reg > 0 {
			break
		}
		if time.Now().After(regDeadline) {
			t.Fatalf("background register was never attempted (heartbeat=%d)", heartbeats)
		}
		time.Sleep(50 * time.Millisecond)
	}

	mu.Lock()
	t.Logf("heartbeat=%d registerAttempts=%d (register rejected, heartbeat unaffected)", heartbeats, registers)
	mu.Unlock()

	close(quit)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop after quit")
	}
}
