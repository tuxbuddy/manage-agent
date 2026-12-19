// k8s_loop_test.go 非容器节点 unsupported 上报退避的回归（#122）：
// 双 unsupported 首轮如实上报一次，之后退避到小时级；socket 出现恢复常规节奏。
package httpreport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// TestK8sLoopUnsupportedBackoff 非 K8s 节点（无 CRI socket、无 Node API）：
// unsupported 只按常规节奏上报一次，随后的上报被拉开到退避周期；
// 旧实现每 5 分钟一封 unsupported（0.2 req/min/节点）。
func TestK8sLoopUnsupportedBackoff(t *testing.T) {
	var mu sync.Mutex
	var posts []time.Time
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/k8s-resources", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		posts = append(posts, time.Now())
		mu.Unlock()
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	oldBackoff := k8sUnsupportedBackoff
	k8sUnsupportedBackoff = 400 * time.Millisecond
	t.Cleanup(func() { k8sUnsupportedBackoff = oldBackoff })

	k8sCfg := config.K8sConfig{
		Enabled:   true,
		CRISocket: filepath.Join(t.TempDir(), "absent.sock"),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runK8sLoopWithInterval(ctx, client, func() uint64 { return 7 }, k8sCfg,
			60*time.Millisecond, logx.Nop())
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })

	// 首轮上报到达后，下一个上报必须被退避拉开（≥300ms，而不是常规节奏
	// 下立刻重试）。
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(posts)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(posts) < 2 {
		t.Fatalf("expected >=2 posts (first + backoff-rhythm), got %d", len(posts))
	}
	if gap := posts[1].Sub(posts[0]); gap < 300*time.Millisecond {
		t.Fatalf("second post arrived %v after first, want >=300ms (backoff engaged)", gap)
	}
	// 退避节奏下 1s 内不应出现常规密度（每 400ms 一封）。
	if n := len(posts); n > 5 {
		t.Fatalf("too many posts in test window: %d (backoff not effective)", n)
	}
}

// TestK8sLoopUnsupportedResumesOnSocket 退避期间 CRI socket 出现（本地
// stat 探测，零请求）：下一轮回到常规周期。
func TestK8sLoopUnsupportedResumesOnSocket(t *testing.T) {
	var mu sync.Mutex
	var posts []time.Time
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/k8s-resources", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		posts = append(posts, time.Now())
		mu.Unlock()
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	oldBackoff := k8sUnsupportedBackoff
	k8sUnsupportedBackoff = 5 * time.Second
	t.Cleanup(func() { k8sUnsupportedBackoff = oldBackoff })

	sock := filepath.Join(t.TempDir(), "cri.sock")
	k8sCfg := config.K8sConfig{
		Enabled:   true,
		CRISocket: sock,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runK8sLoopWithInterval(ctx, client, func() uint64 { return 7 }, k8sCfg,
			100*time.Millisecond, logx.Nop())
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })

	// 首轮上报（unsupported，进入退避）。
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(posts)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	// socket 出现：下一轮应在常规周期（~1s）内到达，而不是退避的 5s。
	if err := touchFile(sock); err != nil {
		t.Fatalf("touch socket: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(posts)
		mu.Unlock()
		if n >= 2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	t.Fatalf("socket appearance did not resume normal cadence (posts=%d)", len(posts))
}

func touchFile(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	return f.Close()
}
