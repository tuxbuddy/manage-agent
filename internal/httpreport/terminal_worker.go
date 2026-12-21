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
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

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

	// terminalLongPollWait 长轮询让服务端 hold 的时长（wait_ms 参数，#115）。
	terminalLongPollWait = 20 * time.Second
	// terminalRateLimitRPS 终端通道客户端限速（≤6 rps，#115）：给同节点
	// 心跳/指标上报留出 per-agent 10 rps 接入限流的额度。
	terminalRateLimitRPS = 6
	// terminalRateLimitBurst 令牌桶突发容量。
	terminalRateLimitBurst = 6
	// terminalBackoffInit / terminalBackoffMax 收到 429 后的指数退避起点与上限。
	terminalBackoffInit = 500 * time.Millisecond
	terminalBackoffMax  = 30 * time.Second
)

// terminalRateLimiter 终端通道共享的队列式令牌桶（#115）：超过速率时调用方
// 排队等待而不是丢弃，为同节点心跳/指标留出接入限流额度。worker 的全部
// 终端请求都在单个 loop goroutine 上顺序经过这里，排队深度天然有界。
type terminalRateLimiter struct {
	mu     sync.Mutex
	tokens float64
	max    float64
	rate   float64 // tokens / second
	last   time.Time
}

func newTerminalRateLimiter(ratePerSec float64, burst int) *terminalRateLimiter {
	if ratePerSec <= 0 || burst <= 0 {
		return nil
	}
	return &terminalRateLimiter{
		tokens: float64(burst),
		max:    float64(burst),
		rate:   ratePerSec,
		last:   time.Now(),
	}
}

// wait 阻塞直到拿到一个令牌；ctx 取消时返回 ctx.Err()。
func (l *terminalRateLimiter) wait(ctx context.Context) error {
	for {
		l.mu.Lock()
		now := time.Now()
		l.tokens += now.Sub(l.last).Seconds() * l.rate
		if l.tokens > l.max {
			l.tokens = l.max
		}
		l.last = now
		if l.tokens >= 1 {
			l.tokens--
			l.mu.Unlock()
			return nil
		}
		wait := time.Duration((1 - l.tokens) / l.rate * float64(time.Second))
		l.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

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
		safe := trimIncompleteUTF8Tail(p[:remain])
		b.buf.Write(safe)
		b.dropped += len(p) - len(safe)
	default:
		b.buf.Write(p)
	}
	return len(p), nil
}

// trimIncompleteUTF8Tail 在字节上限处切到多字节字符中间时，丢掉不完整的
// 尾字符（最多 3 字节），避免输出缓冲留下非法 UTF-8 尾字节。
func trimIncompleteUTF8Tail(p []byte) []byte {
	if len(p) == 0 || utf8.Valid(p) {
		return p
	}
	for i := 1; i <= utf8.UTFMax && i <= len(p); i++ {
		if !utf8.RuneStart(p[len(p)-i]) {
			continue
		}
		if utf8.FullRune(p[len(p)-i:]) {
			return p
		}
		return p[:len(p)-i]
	}
	return p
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
	// idleInterval 是空闲轮询周期（#115）：上一轮 tick 没有活跃会话时使用；
	// 0 = 关闭自适应，始终按 interval 轮询（与历史行为一致）。
	idleInterval time.Duration
	// longPoll 为 true 时 terminal-work 带 wait_ms 长轮询（#115）；服务端
	// 未支持时忽略参数立即返回，自动退化为自适应短轮询。
	longPoll     bool
	longPollWait time.Duration
	// limiter 是全部终端请求共享的客户端限速器（≤6 rps，队列不丢弃）。
	limiter *terminalRateLimiter
	// backoff 是收到 429 后的指数退避时长（纳秒；带抖动叠加到下一轮等待上），
	// 一次成功请求即清零。loop goroutine 写、测试/诊断读，用原子量避免竞争。
	backoff atomic.Int64
	// lastSessions 记录上一轮 tick 看到的活跃会话数，决定下一轮用快/空闲
	// 间隔（仅在 loop goroutine 上读写）。
	lastSessions int
	// lastPollElapsed 是上一轮 terminal-work 请求的耗时，用于识别长轮询
	// 是否真的被服务端 hold（退化时按短轮询节奏）。
	lastPollElapsed time.Duration

	// mu 保护 shells / failedStarts / pollFails 的并发访问：tick/stopAll 在
	// loop goroutine 上写，runningShells() 供测试/诊断线程安全读取。
	mu           sync.Mutex
	shells       map[uint64]*terminalShell
	failedStarts map[uint64]bool
	pollFails    int
	// pendingAcks 按会话累计已成功写入 stdin 的输入 id（#96 投递确认）：
	// 随该会话下一轮回传携带；会话结束仍有未确认时补发一次纯 ack 回传。
	pendingAcks map[uint64][]uint64
}

func newTerminalWorker(client *Client, agentID func() uint64, interval time.Duration, log logx.Logger) *terminalWorker {
	return &terminalWorker{
		client: client, agentID: agentID, interval: interval, log: log,
		longPollWait: terminalLongPollWait,
		limiter:      newTerminalRateLimiter(terminalRateLimitRPS, terminalRateLimitBurst),
		shells:       map[uint64]*terminalShell{},
		failedStarts: map[uint64]bool{},
		pendingAcks:  map[uint64][]uint64{},
	}
}

// setPollOptions 配置自适应空闲间隔与长轮询（#115），须在 loop 启动前调用。
// idleInterval <= 0 表示关闭自适应（始终快间隔）。
func (w *terminalWorker) setPollOptions(idleInterval time.Duration, longPoll bool) {
	w.idleInterval = idleInterval
	w.longPoll = longPoll
	w.longPollWait = terminalLongPollWait
}

// runningShells 返回当前存活会话 shell 数（线程安全，测试/诊断用）。
func (w *terminalWorker) runningShells() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.shells)
}

// returnAcks 把未成功投递的输入确认退回待发队列（保序前插，下一轮优先携带）。
func (w *terminalWorker) returnAcks(sessionID uint64, acks []uint64) {
	if len(acks) == 0 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pendingAcks[sessionID] = append(acks, w.pendingAcks[sessionID]...)
}

// nextDelay 计算下一轮 tick 前的等待（#115）：
//   - 基线按「上一轮活跃会话数」在快/空闲间隔之间自适应切换（idleInterval=0
//     时始终快间隔）；
//   - 长轮询被服务端真实 hold（耗时接近 wait_ms）时立即续接下一轮；
//   - 每个 tick 重新随机 ±15% 抖动（与其余循环同口径，避免同相轮询）；
//   - 429 退避（指数 + 抖动）叠加在基线上。
func (w *terminalWorker) nextDelay() time.Duration {
	const jitterFloor = minTerminalPollInterval
	if w.longPoll && w.lastPollElapsed >= w.longPollWait*3/4 {
		// 服务端确实 hold 满窗口：空闲请求量已归零，立即续接。
		return jitterFloor
	}
	base := w.interval
	if w.idleInterval > 0 && w.lastSessions == 0 {
		base = w.idleInterval
	}
	if base < jitterFloor {
		base = jitterFloor
	}
	delay := jitterInterval(base)
	if backoff := w.backoff.Load(); backoff > 0 {
		delay += time.Duration(rand.Int63n(backoff + 1))
	}
	return delay
}

func (w *terminalWorker) loop(ctx context.Context) {
	defer w.stopAll()
	for {
		if ctx.Err() != nil {
			return
		}
		w.tick(ctx)
		timer := time.NewTimer(w.nextDelay())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// acquire 令牌桶放行（队列不丢弃）；ctx 取消时返回错误。
func (w *terminalWorker) acquire(ctx context.Context) error {
	if w.limiter == nil {
		return nil
	}
	return w.limiter.wait(ctx)
}

// isRateLimited 识别控制面 429：优先读 call 返回的结构化状态码
// （httpStatusError），兜底匹配错误文本（服务端 envelope message 里也可能
// 携带状态文本）。
func isRateLimited(err error) bool {
	if err == nil {
		return false
	}
	var se *httpStatusError
	if errors.As(err, &se) {
		return se.status == http.StatusTooManyRequests
	}
	msg := err.Error()
	return strings.Contains(msg, "429") || strings.Contains(msg, "Too Many Requests")
}

// markRateLimited 收到 429：指数退避（首次 500ms，×2，上限 30s）。
func (w *terminalWorker) markRateLimited() {
	cur := w.backoff.Load()
	if cur <= 0 {
		w.backoff.Store(int64(terminalBackoffInit))
		return
	}
	next := time.Duration(cur) * 2
	if next > terminalBackoffMax {
		next = terminalBackoffMax
	}
	w.backoff.Store(int64(next))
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
	waitMs := 0
	if w.longPoll {
		waitMs = int(w.longPollWait / time.Millisecond)
	}
	if err := w.acquire(ctx); err != nil {
		return
	}
	pollStart := time.Now()
	work, err := w.client.TerminalWork(ctx, agentID, terminalWorkLimit, waitMs)
	w.lastPollElapsed = time.Since(pollStart)
	if err != nil {
		if isRateLimited(err) {
			w.markRateLimited()
		}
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
	w.backoff.Store(0)
	w.lastSessions = len(work.Sessions)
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

	// 会话已关闭：异步按进程组清杀（不阻塞其它会话的输出上报）；
	// 会话内未确认的输入 ack 补发一次纯 ack 回传（服务端按 agent 鉴权、
	// 幂等；会话已关时返回 NotFound 则放弃——输入已随会话关闭失效）。
	for _, sh := range toStop {
		go sh.stop()
	}
	for _, sh := range toStop {
		w.mu.Lock()
		acks := w.pendingAcks[sh.id]
		delete(w.pendingAcks, sh.id)
		w.mu.Unlock()
		if len(acks) == 0 {
			continue
		}
		if acqErr := w.acquire(ctx); acqErr != nil {
			w.log.Warn("terminal ack flush skipped (rate limited)", "session_id", sh.id)
			continue
		}
		if err := w.client.ReportTerminalOutput(ctx, agentID, TerminalOutputReport{
			SessionID: sh.id, AckInputIDs: acks,
		}); err != nil {
			w.log.Warn("terminal ack flush failed", "session_id", sh.id, logx.ErrKey, err)
		}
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
			continue
		}
		// 写入成功即记录投递确认（#96）：未确认 = 租约过期重投（命令至多
		// 重复执行一次，不静默丢失）。
		if in.ID != 0 {
			w.mu.Lock()
			w.pendingAcks[in.SessionID] = append(w.pendingAcks[in.SessionID], in.ID)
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
		w.mu.Lock()
		if acks := w.pendingAcks[sh.id]; len(acks) > 0 {
			report.AckInputIDs = acks
			delete(w.pendingAcks, sh.id)
		}
		w.mu.Unlock()
		if acqErr := w.acquire(ctx); acqErr != nil {
			sh.pendingReport = data
			w.returnAcks(sh.id, report.AckInputIDs)
			continue
		}
		if err := w.client.ReportTerminalOutput(ctx, agentID, report); err != nil {
			// 上报失败：数据保留待重试（#114），不再丢弃；ack 一并退回
			// （下一轮随重试数据携带）。
			sh.pendingReport = data
			w.returnAcks(sh.id, report.AckInputIDs)
			if isRateLimited(err) {
				w.markRateLimited()
			}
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
