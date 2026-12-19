package httpreport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

func TestTerminalWorkerRunsShellAndReportsOutput(t *testing.T) {
	var mu sync.Mutex
	active := true
	sentInput := false
	var outputs []TerminalOutputReport

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/terminal-work", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		resp := map[string]any{"sessions": []uint64{}, "inputs": []map[string]any{}}
		if active {
			resp["sessions"] = []uint64{7}
			if !sentInput {
				resp["inputs"] = []map[string]any{{"id": 1, "session_id": 7, "data": "echo agent-terminal-ok\n"}}
				sentInput = true
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "success", "data": resp})
	})
	mux.HandleFunc("/api/v1/agents/7/terminal-output", func(w http.ResponseWriter, r *http.Request) {
		var rep TerminalOutputReport
		if err := json.NewDecoder(r.Body).Decode(&rep); err == nil {
			mu.Lock()
			outputs = append(outputs, rep)
			mu.Unlock()
		}
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"ok":true}}`))
	})
	// 客户端用 X-Agent-Token 调端点；测试里不校验鉴权，只需要路径命中。
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	worker := newTerminalWorker(client, func() uint64 { return 7 }, 30*time.Millisecond, logx.Nop())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { worker.loop(ctx); close(done) }()

	deadline := time.Now().Add(5 * time.Second)
	var gotOutput bool
	for time.Now().Before(deadline) {
		mu.Lock()
		for _, rep := range outputs {
			if strings.Contains(rep.Data, "agent-terminal-ok") {
				gotOutput = true
			}
		}
		mu.Unlock()
		if gotOutput {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !gotOutput {
		cancel()
		<-done
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("shell output not reported, got %+v", outputs)
	}

	// 会话关闭：下一次拉取不再返回会话 id，worker 应结束本地 shell。
	mu.Lock()
	active = false
	mu.Unlock()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		workerShellsMuCheck(worker)
		if countWorkerShells(worker) == 0 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if n := countWorkerShells(worker); n != 0 {
		t.Fatalf("shell should be stopped after session closed, got %d", n)
	}
	cancel()
	<-done
}

func countWorkerShells(w *terminalWorker) int {
	// 测试单 goroutine 写、测试 goroutine 读：仅用于断言最终收敛，容忍竞态读。
	return len(w.shells)
}

func workerShellsMuCheck(_ *terminalWorker) {}
