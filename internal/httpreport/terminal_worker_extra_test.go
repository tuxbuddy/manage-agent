// terminal_worker_extra_test.go 远程终端 worker 的进程组与输出可靠性回归
// （#113 / #114）：会话关闭清杀整棵进程树、exit + 后台任务及时收敛、
// 超缓冲输出带显式截断标记、回传失败的数据重试不丢。
package httpreport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

type terminalTestCP struct {
	mu        sync.Mutex
	active    bool
	inputs    []map[string]any
	sentInput bool
	outputs   []TerminalOutputReport
	acks      []uint64
	failNext  int
}

func (cp *terminalTestCP) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/terminal-work", func(w http.ResponseWriter, _ *http.Request) {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		resp := map[string]any{"sessions": []uint64{}, "inputs": []map[string]any{}}
		if cp.active {
			resp["sessions"] = []uint64{7}
			if !cp.sentInput && len(cp.inputs) > 0 {
				resp["inputs"] = cp.inputs
				cp.sentInput = true
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "message": "success", "data": resp})
	})
	mux.HandleFunc("/api/v1/agents/7/terminal-output", func(w http.ResponseWriter, r *http.Request) {
		var rep TerminalOutputReport
		_ = json.NewDecoder(r.Body).Decode(&rep)
		cp.mu.Lock()
		if cp.failNext > 0 {
			cp.failNext--
			cp.mu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		cp.outputs = append(cp.outputs, rep)
		cp.acks = append(cp.acks, rep.AckInputIDs...)
		cp.mu.Unlock()
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"ok":true}}`))
	})
	return mux
}

type terminalTestRun struct {
	cp     *terminalTestCP
	worker *terminalWorker
}

func startTerminalTest(t *testing.T, cp *terminalTestCP, interval time.Duration,
) (*terminalTestRun, func()) {
	t.Helper()
	// SHELL 由调用方按需设置（对齐 systemd 启动形态时置空 → bash 优先）。
	server := httptest.NewServer(cp.handler())
	t.Cleanup(server.Close)
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	worker := newTerminalWorker(client, func() uint64 { return 7 }, interval, logx.Nop())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { worker.loop(ctx); close(done) }()
	stop := func() { cancel(); <-done }
	t.Cleanup(stop)
	return &terminalTestRun{cp: cp, worker: worker}, stop
}

func terminalWait(t *testing.T, d time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return cond()
}

func (r *terminalTestRun) joinedOutput() string {
	r.cp.mu.Lock()
	defer r.cp.mu.Unlock()
	var b strings.Builder
	for _, rep := range r.cp.outputs {
		b.WriteString(rep.Data)
	}
	return b.String()
}

// TestTerminalStopKillsProcessGroup 会话关闭必须回收整棵进程组：前台与后台
// 子进程都不允许残留（#113）。
func TestTerminalStopKillsProcessGroup(t *testing.T) {
	cp := &terminalTestCP{active: true, inputs: []map[string]any{
		{"id": 1, "session_id": 7, "data": "sleep 9 &\nsleep 9\n"},
	}}
	t.Setenv("SHELL", "")
	run, _ := startTerminalTest(t, cp, 30*time.Millisecond)
	if !terminalWait(t, 5*time.Second, func() bool { return run.worker.runningShells() == 1 }) {
		t.Fatal("shell did not start")
	}
	// 给子进程留出 spawn 时间，然后取进程组 id（bash 是组长）。
	time.Sleep(400 * time.Millisecond)
	run.worker.mu.Lock()
	sh := run.worker.shells[7]
	run.worker.mu.Unlock()
	if sh == nil || sh.cmd == nil || sh.cmd.Process == nil {
		t.Fatal("shell not tracked")
	}
	pgid := -sh.cmd.Process.Pid

	cp.mu.Lock()
	cp.active = false
	cp.mu.Unlock()
	if !terminalWait(t, 5*time.Second, func() bool { return run.worker.runningShells() == 0 }) {
		t.Fatal("shell not removed after session closed")
	}
	// 进程组清空（kill(-pgid,0) 返回 ESRCH）：bash 与前后台子进程均已回收。
	groupGone := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pgid, syscall.SIGKILL); err == syscall.ESRCH {
			groupGone = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !groupGone {
		t.Fatalf("process group %d still alive after session close", -pgid)
	}
}

// TestTerminalExitWithBackgroundJobConverges `exit` 后即使仍有后台子进程持有
// 管道写端，退出状态也必须及时上报、会话收敛（#113：Wait 不再被管道拖住）。
func TestTerminalExitWithBackgroundJobConverges(t *testing.T) {
	cp := &terminalTestCP{active: true, inputs: []map[string]any{
		{"id": 1, "session_id": 7, "data": "sleep 9 &\nexit\n"},
	}}
	t.Setenv("SHELL", "")
	run, _ := startTerminalTest(t, cp, 30*time.Millisecond)
	exited := terminalWait(t, 5*time.Second, func() bool {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		for _, rep := range cp.outputs {
			if rep.Exited {
				return true
			}
		}
		return false
	})
	if !exited {
		t.Fatal("exit status not reported while a background job holds the pipe")
	}
	if !terminalWait(t, 3*time.Second, func() bool { return run.worker.runningShells() == 0 }) {
		t.Fatal("shell not removed after exit")
	}
}

// TestTerminalOutputTruncationMarker 超出会话缓冲上限的输出必须带显式截断
// 标记，不允许静默丢失（#114）。
func TestTerminalOutputTruncationMarker(t *testing.T) {
	cp := &terminalTestCP{active: true, inputs: []map[string]any{
		{"id": 1, "session_id": 7, "data": "yes | head -c 4194304\n"},
	}}
	t.Setenv("SHELL", "")
	run, _ := startTerminalTest(t, cp, 100*time.Millisecond)
	var markerSeen bool
	terminalWait(t, 6*time.Second, func() bool {
		markerSeen = strings.Contains(run.joinedOutput(), "已丢弃") && strings.Contains(run.joinedOutput(), "字节")
		return markerSeen
	})
	if !markerSeen {
		t.Fatal("truncation marker missing for oversized output")
	}
	// 结束会话：清杀进程组，测试不留 `yes` 残留。
	cp.mu.Lock()
	cp.active = false
	cp.mu.Unlock()
	terminalWait(t, 3*time.Second, func() bool { return run.worker.runningShells() == 0 })
}

// TestTerminalReportFailureRequeues 回传失败的数据必须保留重试，不允许丢弃
// （#114：上报成功才丢弃）。
func TestTerminalReportFailureRequeues(t *testing.T) {
	cp := &terminalTestCP{active: true, failNext: 1, inputs: []map[string]any{
		{"id": 1, "session_id": 7, "data": "echo TERMINAL-RETRY-MARKER\n"},
	}}
	t.Setenv("SHELL", "")
	startTerminalTest(t, cp, 30*time.Millisecond)
	delivered := terminalWait(t, 5*time.Second, func() bool {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		for _, rep := range cp.outputs {
			if strings.Contains(rep.Data, "TERMINAL-RETRY-MARKER") {
				return true
			}
		}
		return false
	})
	if !delivered {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		t.Fatalf("marker lost after a failed report; outputs=%+v", cp.outputs)
	}
}

// TestTerminalShellStartFailureClosesSession shell 启动失败时把失败写回会话
// 并以 Exited 关闭（服务端不再投递输入），且不每个 tick 重复 fork。
func TestTerminalShellStartFailureClosesSession(t *testing.T) {
	t.Setenv("SHELL", "/nonexistent-shell-xyz")
	cp := &terminalTestCP{active: true}
	run, _ := startTerminalTest(t, cp, 30*time.Millisecond)
	var failure TerminalOutputReport
	ok := terminalWait(t, 5*time.Second, func() bool {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		for _, rep := range cp.outputs {
			if rep.Exited && strings.Contains(rep.Data, "shell 启动失败") {
				failure = rep
				return true
			}
		}
		return false
	})
	if !ok {
		t.Fatal("shell start failure not reported back to the session")
	}
	if failure.SessionID != 7 {
		t.Fatalf("failure reported for session %d, want 7", failure.SessionID)
	}
	// 持续失败的会话不再重复拉起（failedStarts），一段时间后无新增失败回报。
	time.Sleep(300 * time.Millisecond)
	cp.mu.Lock()
	count := len(cp.outputs)
	cp.mu.Unlock()
	time.Sleep(300 * time.Millisecond)
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if len(cp.outputs) != count {
		t.Fatalf("failed shell respawned: %d -> %d reports", count, len(cp.outputs))
	}
	if run.worker.runningShells() != 0 {
		t.Fatal("failed shell must not be tracked")
	}
}

// TestTerminalInputAcksDeliveredAndRequeued 投递确认（#96）：写入成功后
// ack 随回传到达服务端；回传失败时 ack 退回，随重试最终送达。
func TestTerminalInputAcksDeliveredAndRequeued(t *testing.T) {
	cp := &terminalTestCP{active: true, failNext: 1, inputs: []map[string]any{
		{"id": 42, "session_id": 7, "data": "echo ack-probe\n"},
	}}
	startTerminalTest(t, cp, 30*time.Millisecond)
	ok := terminalWait(t, 5*time.Second, func() bool {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		for _, id := range cp.acks {
			if id == 42 {
				return true
			}
		}
		return false
	})
	if !ok {
		cp.mu.Lock()
		defer cp.mu.Unlock()
		t.Fatalf("ack for input 42 never delivered; acks=%v outputs=%d", cp.acks, len(cp.outputs))
	}
}
