// terminal_worker.go 远程终端 agent 侧执行器：
//
//   - 轮询 /api/v1/agents/:id/terminal-work 获取活跃会话与未投递输入；
//   - 每个活跃会话对应一个本地持久 shell 进程（/bin/bash 优先，无则 /bin/sh），
//     以 stdin 管道写入输入行，stdout+stderr 合并读入有界缓冲；
//   - 每轮把缓冲输出与 shell 退出状态回传 /api/v1/agents/:id/terminal-output；
//   - 会话从活跃列表消失（浏览器关闭或新会话顶替）时结束本地 shell。
//
// 非 PTY：不支持全屏交互程序（vim/top），但 cd/export 等 shell 状态在会话内持久。
package httpreport

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/oekit/logx"
)

const (
	defaultTerminalPollInterval = 300 * time.Millisecond
	minTerminalPollInterval     = 100 * time.Millisecond
	terminalWorkLimit           = 50
	terminalMaxOutBuffer        = 256 << 10
)

// syncBuffer 并发安全的有界输出缓冲（stdout/stderr 共用）。
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remain := terminalMaxOutBuffer - b.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			b.buf.Write(p[:remain])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

// Drain 取出并清空当前缓冲内容。
func (b *syncBuffer) Drain() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.buf.String()
	b.buf.Reset()
	return out
}

type terminalShell struct {
	id       uint64
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	buf      *syncBuffer
	done     chan error
	exited   bool
	exitCode int
}

func (s *terminalShell) stop() {
	if s.stdin != nil {
		_ = s.stdin.Close()
	}
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
}

func terminalShellPath() string {
	if shell := os.Getenv("SHELL"); shell != "" {
		return shell
	}
	if _, err := os.Stat("/bin/bash"); err == nil {
		return "/bin/bash"
	}
	return "/bin/sh"
}

func startTerminalShell(id uint64) (*terminalShell, error) {
	cmd := exec.Command(terminalShellPath())
	cmd.Dir = "/"
	cmd.Env = append(os.Environ(), "TERM=dumb", "PS1=", "PS2=")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	buf := &syncBuffer{}
	cmd.Stdout = buf
	cmd.Stderr = buf
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, err
	}
	sh := &terminalShell{id: id, cmd: cmd, stdin: stdin, buf: buf, done: make(chan error, 1)}
	go func() { sh.done <- cmd.Wait() }()
	return sh, nil
}

type terminalWorker struct {
	client   *Client
	agentID  func() uint64
	interval time.Duration
	log      logx.Logger
	// mu 保护 shells 映射的并发访问：tick/stopAll 在 loop goroutine 上写，
	// runningShells() 供测试/诊断线程安全读取。
	mu     sync.Mutex
	shells map[uint64]*terminalShell
}

func newTerminalWorker(client *Client, agentID func() uint64, interval time.Duration, log logx.Logger) *terminalWorker {
	return &terminalWorker{
		client: client, agentID: agentID, interval: interval, log: log,
		shells: map[uint64]*terminalShell{},
	}
}

// runningShells 返回当前存活会话 shell 数（线程安全，测试/诊断用）。
func (w *terminalWorker) runningShells() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.shells)
}

func (w *terminalWorker) loop(ctx context.Context) {
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	defer w.stopAll()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.tick(ctx)
		}
	}
}

func (w *terminalWorker) stopAll() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for id, sh := range w.shells {
		sh.stop()
		delete(w.shells, id)
	}
}

func (w *terminalWorker) tick(ctx context.Context) {
	agentID := w.agentID()
	if agentID == 0 {
		return
	}
	work, err := w.client.TerminalWork(ctx, agentID, terminalWorkLimit)
	if err != nil {
		w.log.Warn("terminal work poll failed", logx.ErrKey, err)
		return
	}
	if work == nil {
		return
	}
	active := make(map[uint64]bool, len(work.Sessions))
	for _, id := range work.Sessions {
		active[id] = true
	}
	w.mu.Lock()
	// 会话不再活跃 → 结束本地 shell；新活跃会话 → 启动 shell。
	for id, sh := range w.shells {
		if !active[id] {
			sh.stop()
			delete(w.shells, id)
		}
	}
	for id := range active {
		if _, ok := w.shells[id]; ok {
			continue
		}
		sh, startErr := startTerminalShell(id)
		if startErr != nil {
			w.log.Warn("terminal shell start failed", "session_id", id, logx.ErrKey, startErr)
			continue
		}
		w.shells[id] = sh
		w.log.Info("terminal shell started", "session_id", id)
	}
	w.mu.Unlock()
	// 投递输入：查表持锁、stdin 写放锁外（避免持锁做 IO）。
	for _, in := range work.Inputs {
		w.mu.Lock()
		sh := w.shells[in.SessionID]
		w.mu.Unlock()
		if sh == nil {
			continue
		}
		if _, writeErr := io.WriteString(sh.stdin, in.Data); writeErr != nil {
			w.log.Warn("terminal input write failed", "session_id", in.SessionID, logx.ErrKey, writeErr)
			w.mu.Lock()
			sh.stop()
			delete(w.shells, in.SessionID)
			w.mu.Unlock()
		}
	}
	// 回传输出与退出状态：快照持锁、上报放锁外。
	w.mu.Lock()
	snapshot := make([]*terminalShell, 0, len(w.shells))
	for _, sh := range w.shells {
		snapshot = append(snapshot, sh)
	}
	w.mu.Unlock()
	for _, sh := range snapshot {
		if !sh.exited {
			select {
			case exitErr := <-sh.done:
				sh.exited = true
				if exitErr != nil {
					if ee, ok := exitErr.(*exec.ExitError); ok {
						sh.exitCode = ee.ExitCode()
					} else {
						sh.exitCode = -1
					}
				}
			default:
			}
		}
		data := sh.buf.Drain()
		if data == "" && !sh.exited {
			continue
		}
		report := TerminalOutputReport{
			SessionID: sh.id, Data: data, Exited: sh.exited, ExitCode: sh.exitCode,
		}
		if err := w.client.ReportTerminalOutput(ctx, agentID, report); err != nil {
			w.log.Warn("terminal output report failed", "session_id", sh.id, logx.ErrKey, err)
			continue
		}
		if sh.exited {
			w.mu.Lock()
			if w.shells[sh.id] == sh {
				delete(w.shells, sh.id)
			}
			w.mu.Unlock()
			w.log.Info("terminal shell exited", "session_id", sh.id, "exit_code", sh.exitCode)
		}
	}
}
