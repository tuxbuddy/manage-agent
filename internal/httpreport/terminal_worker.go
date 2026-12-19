// terminal_worker.go 远程终端 agent 侧执行器：
//
//   - 轮询 /api/v1/agents/:id/terminal-work 获取活跃会话与未投递输入；
//   - 每个活跃会话对应一个本地持久 shell 进程（/bin/bash 优先，无则 /bin/sh），
//     以 stdin 管道写入输入行，stdout+stderr 合并读入有界缓冲；
//   - 每轮把缓冲输出与 shell 退出状态回传 /api/v1/agents/:id/terminal-output；
//   - 会话从活跃列表消失（浏览器关闭或新会话顶替）时结束本地 shell。
//
// 非 PTY：不支持全屏交互程序（vim/top），但 cd/export 等 shell 状态在会话内持久。
//
// 进程模型（#113）：shell 及其子进程在独立进程组；stdout/stderr 走自建 os.Pipe
// 直传——exec 不再起拷贝 goroutine，Wait 只等 shell 本身退出，`exit` 后即使仍有
// 后台子进程持有管道写端也能及时感知退出；会话关闭与 shell 退出都按进程组清杀
// （SIGTERM → 宽限 → SIGKILL），前后台子进程一并回收。输出管道写满即子进程阻塞
// （天然背压，不静默丢数据），超出会话缓冲上限的部分带显式截断标记（#114）；
// 回传失败的数据保留下轮合并重试，上报成功才丢弃。
package httpreport

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/oekit/logx"
)

const (
	defaultTerminalPollInterval = 300 * time.Millisecond
	minTerminalPollInterval     = 100 * time.Millisecond
	terminalWorkLimit           = 50
	// terminalMaxOutBuffer 会话输出缓冲上限；超出部分丢弃并在 Drain 时附带截断标记。
	terminalMaxOutBuffer = 256 << 10
	// terminalStopGrace 进程组 SIGTERM 后的宽限期，超时 SIGKILL。
	terminalStopGrace = 2 * time.Second
	// terminalPollFailLogEvery 控制面不可达时每 N 次失败打一条 Warn
	//（缺省 300ms 一轮 → 约 6s 一条，避免断链期间刷屏）。
	terminalPollFailLogEvery = 20
)

// truncationMarker 截断标记（控制台直接可见，禁止静默丢输出，#114）。
func truncationMarker(dropped int) string {
	return fmt.Sprintf("\n[manage-agent] 输出超出会话缓冲上限，已丢弃 %d 字节\n", dropped)
}

// syncBuffer 并发安全的有界输出缓冲（stdout/stderr 共用）；超限丢弃并累计
// dropped，Drain 时附带显式截断标记。
type syncBuffer struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	dropped int
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	remain := terminalMaxOutBuffer - b.buf.Len()
	switch {
	case remain <= 0:
		b.dropped += len(p)
	case len(p) > remain:
		b.buf.Write(p[:remain])
		b.dropped += len(p) - remain
	default:
		b.buf.Write(p)
	}
	return len(p), nil
}

// Drain 取出并清空当前缓冲内容；有丢弃时附加截断标记。
func (b *syncBuffer) Drain() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.buf.String()
	b.buf.Reset()
	if b.dropped > 0 {
		out += truncationMarker(b.dropped)
		b.dropped = 0
	}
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
	// pendingReport 已排空但尚未成功上报的数据（#114：上报成功才丢弃，
	// 失败保留下轮与新排空的数据合并重试）。
	pendingReport string
	stopOnce      sync.Once
}

// stop 关闭 stdin 并按进程组清杀：SIGTERM → 宽限 → SIGKILL（#113）。
// 幂等（stopOnce）；-pgid 对已不存在的组返回 ESRCH，安全重入。
func (s *terminalShell) stop() {
	s.stopOnce.Do(func() {
		if s.stdin != nil {
			_ = s.stdin.Close()
		}
		if s.cmd == nil || s.cmd.Process == nil {
			return
		}
		signalGroup(s.cmd, syscall.SIGTERM)
		select {
		case <-s.done:
		case <-time.After(terminalStopGrace):
			signalGroup(s.cmd, syscall.SIGKILL)
			// 再给 Wait 一小段时间收尾（读端在 Wait 后关闭，读 goroutine 随之退出）。
			select {
			case <-s.done:
			case <-time.After(time.Second):
			}
		}
	})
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

// startTerminalShell 启动会话 shell：独立进程组 + 自建输出管道（见包注释）。
func startTerminalShell(id uint64) (*terminalShell, error) {
	cmd := exec.Command(terminalShellPath())
	cmd.Dir = "/"
	cmd.Env = append(os.Environ(), "TERM=dumb", "PS1=", "PS2=")
	// 独立进程组：会话关闭可以一次清杀整棵进程树（与命令/插件通道同口径）。
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	// *os.File 直传：exec 不为它起拷贝 goroutine，Wait 不等管道排空。
	cmd.Stdout = stdoutW
	cmd.Stderr = stdoutW
	sh := &terminalShell{id: id, cmd: cmd, stdin: stdin, buf: &syncBuffer{}, done: make(chan error, 1)}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return nil, err
	}
	// 父进程侧的写端副本必须关闭，否则读端永远等不到 EOF。
	_ = stdoutW.Close()
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, rerr := stdoutR.Read(buf)
			if n > 0 {
				sh.buf.Write(buf[:n])
			}
			if rerr != nil {
				return
			}
		}
	}()
	go func() {
		waitErr := cmd.Wait()
		_ = stdoutR.Close() // 解除读 goroutine 的阻塞
		sh.done <- waitErr
	}()
	return sh, nil
}

type terminalWorker struct {
	client   *Client
	agentID  func() uint64
	interval time.Duration
	log      logx.Logger
	// mu 保护 shells / failedStarts / pollFails 的并发访问：tick/stopAll 在
	// loop goroutine 上写，runningShells() 供测试/诊断线程安全读取。
	mu           sync.Mutex
	shells       map[uint64]*terminalShell
	failedStarts map[uint64]bool
	pollFails    int
}

func newTerminalWorker(client *Client, agentID func() uint64, interval time.Duration, log logx.Logger) *terminalWorker {
	return &terminalWorker{
		client: client, agentID: agentID, interval: interval, log: log,
		shells:       map[uint64]*terminalShell{},
		failedStarts: map[uint64]bool{},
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
	w.shells = map[uint64]*terminalShell{}
	w.failedStarts = map[uint64]bool{}
}

func (w *terminalWorker) tick(ctx context.Context) {
	agentID := w.agentID()
	if agentID == 0 {
		return
	}
	work, err := w.client.TerminalWork(ctx, agentID, terminalWorkLimit)
	if err != nil {
		// 控制面不可达时不要每轮刷屏：首条 + 每 N 条各打一条（#113）。
		w.mu.Lock()
		w.pollFails++
		shouldLog := w.pollFails == 1 || w.pollFails%terminalPollFailLogEvery == 0
		w.mu.Unlock()
		if shouldLog {
			w.log.Warn("terminal work poll failed", logx.ErrKey, err)
		}
		return
	}
	w.mu.Lock()
	w.pollFails = 0
	active := make(map[uint64]bool, len(work.Sessions))
	for _, id := range work.Sessions {
		active[id] = true
	}
	// 锁内只做表操作：fork / 网络上报全部放锁外（此前 fork 在锁内）。
	var toStop []*terminalShell
	for id, sh := range w.shells {
		if !active[id] {
			toStop = append(toStop, sh)
			delete(w.shells, id)
			delete(w.failedStarts, id)
		}
	}
	var toStart []uint64
	for id := range active {
		if _, ok := w.shells[id]; ok {
			continue
		}
		if w.failedStarts[id] {
			continue // 启动失败已回写 Exited 并关闭会话，不再每个 tick 重复 fork
		}
		toStart = append(toStart, id)
	}
	w.mu.Unlock()

	// 会话已关闭：异步按进程组清杀（不阻塞其它会话的输出上报）。
	for _, sh := range toStop {
		go sh.stop()
	}

	for _, id := range toStart {
		sh, startErr := startTerminalShell(id)
		if startErr != nil {
			w.log.Warn("terminal shell start failed", "session_id", id, logx.ErrKey, startErr)
			// 把失败写回会话并以 Exited 关闭：服务端不再向该会话投递输入，
			// 避免空闲窗口内静默吞掉用户敲的每一条命令。
			_ = w.client.ReportTerminalOutput(ctx, agentID, TerminalOutputReport{
				SessionID: id, Data: "[manage-agent] shell 启动失败: " + startErr.Error(), Exited: true,
			})
			w.mu.Lock()
			w.failedStarts[id] = true
			w.mu.Unlock()
			continue
		}
		w.mu.Lock()
		w.shells[id] = sh
		w.mu.Unlock()
		w.log.Info("terminal shell started", "session_id", id)
	}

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
			if w.shells[in.SessionID] == sh {
				delete(w.shells, in.SessionID)
			}
			w.mu.Unlock()
			go sh.stop()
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
				sh.exitCode = extractExitCode(sh.cmd, exitErr)
			default:
			}
		}
		data := sh.buf.Drain()
		if sh.pendingReport != "" {
			data = sh.pendingReport + data
			sh.pendingReport = ""
		}
		if data == "" && !sh.exited {
			continue
		}
		report := TerminalOutputReport{
			SessionID: sh.id, Data: data, Exited: sh.exited, ExitCode: sh.exitCode,
		}
		if err := w.client.ReportTerminalOutput(ctx, agentID, report); err != nil {
			// 上报失败：数据保留待重试（#114），不再丢弃。
			sh.pendingReport = data
			w.log.Warn("terminal output report failed", "session_id", sh.id, logx.ErrKey, err)
			continue
		}
		if sh.exited {
			w.mu.Lock()
			if w.shells[sh.id] == sh {
				delete(w.shells, sh.id)
			}
			w.mu.Unlock()
			// shell 已退出但组内可能还有后台任务：按进程组回收（#113）。
			go sh.stop()
			w.log.Info("terminal shell exited", "session_id", sh.id, "exit_code", sh.exitCode)
		}
	}
}
