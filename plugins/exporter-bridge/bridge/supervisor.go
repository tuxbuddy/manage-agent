package bridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/exporter-bridge/logger"
)

// Supervisor 管理一个 exec 型 exporter 子进程（#96/#97）：
//   - 启动 + 健康检查（GET http://127.0.0.1:<port><scrape_path> 直到 200）；
//   - 崩溃重启：指数退避（base 翻倍至上限，成功启动后重置）；
//   - 优雅退出：SIGTERM → stop_grace 宽限 → SIGKILL；context 取消传导回收
//     （agent 退出 → 全部子进程被回收，无残留监听端口/僵尸）；
//   - 永久失败不空转：二进制缺失/权限不足（exec_start_failed）、args 绑定
//     非回环（listen_not_loopback）→ 结构化 unsupported，不再重试。
//
// 健康检查通过后由 Runtime 周期抓取同一地址；本结构只负责「进程活着且
// /metrics 可达」。
type Supervisor struct {
	name       string
	exePath    string
	args       []string
	healthURL  string
	scrapePath string

	backoffBase   time.Duration
	backoffMax    time.Duration
	healthWait    time.Duration
	healthPoll    time.Duration
	stopGrace     time.Duration
	scrapeTimeout time.Duration

	mu        sync.Mutex
	permanent *UnsupportedReason
	current   *exec.Cmd
	pid       int

	ready    atomic.Bool
	restarts atomic.Int64
	spawned  atomic.Int64

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{} // 管理循环退出（子进程已被回收）
}

// NewSupervisor 构造子进程管理器。
func NewSupervisor(name string, e *Exec, port int, scrapePath string, g *Globals) *Supervisor {
	s := &Supervisor{
		name:          name,
		exePath:       e.Path,
		args:          append([]string(nil), e.Args...),
		healthURL:     fmt.Sprintf("http://127.0.0.1:%d%s", port, scrapePath),
		scrapePath:    scrapePath,
		backoffBase:   time.Duration(g.RestartBackoffMs) * time.Millisecond,
		backoffMax:    time.Duration(g.RestartBackoffMaxMs) * time.Millisecond,
		healthWait:    time.Duration(g.HealthTimeoutSec * float64(time.Second)),
		healthPoll:    time.Duration(g.HealthPollMs) * time.Millisecond,
		stopGrace:     time.Duration(g.StopGraceSec * float64(time.Second)),
		scrapeTimeout: time.Duration(g.TimeoutSec * float64(time.Second)),
		done:          make(chan struct{}),
	}
	return s
}

// Start 启动管理循环（非阻塞；循环内先做 args 回环再校验再拉起进程）。
func (s *Supervisor) Start(parent context.Context) {
	s.ctx, s.cancel = context.WithCancel(parent)
	go s.loop()
}

// Stop 请求退出并等待子进程被回收（幂等；Runtime.Stop 与循环退出双路径都安全）。
func (s *Supervisor) Stop() {
	s.mu.Lock()
	cancel := s.cancel
	done := s.done
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// Ready 报告当前子进程是否已通过健康检查。
func (s *Supervisor) Ready() bool { return s.ready.Load() }

// PID 返回当前子进程 pid（无子进程时 0）。
func (s *Supervisor) PID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pid
}

// RestartCount 返回累计重启次数（崩溃/不健康被杀均计）。
func (s *Supervisor) RestartCount() int64 { return s.restarts.Load() }

// SpawnedTotal 返回累计成功 spawn 的子进程次数（测试「零子进程」断言用）。
func (s *Supervisor) SpawnedTotal() int64 { return s.spawned.Load() }

// Permanent 返回永久 unsupported 原因（ok=false 表示尚无永久失败）。
func (s *Supervisor) Permanent() (UnsupportedReason, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.permanent == nil {
		return UnsupportedReason{}, false
	}
	return *s.permanent, true
}

func (s *Supervisor) setPermanent(reason *UnsupportedReason) {
	s.mu.Lock()
	if s.permanent == nil {
		s.permanent = reason
	}
	s.mu.Unlock()
	logger.Error("exporter %q permanently unsupported: %s: %s", s.name, reason.Code, reason.Detail)
}

// loop 是管理主循环：spawn → 健康检查 → 等待退出 →（崩溃则退避重启）。
func (s *Supervisor) loop() {
	defer close(s.done)
	ctx := s.ctx
	// 防御性再校验：Runtime 构造时已校验，此处兜底（args 与配置可能被改）。
	if err := ValidateListenArgs(s.args); err != nil {
		var unv *UnverifiableError
		if errors.As(err, &unv) {
			s.setPermanent(&UnsupportedReason{ReasonListenUnverifiable, err.Error()})
		} else {
			s.setPermanent(&UnsupportedReason{ReasonListenNotLoopback, err.Error()})
		}
		return
	}
	backoff := s.backoffBase
	for {
		if ctx.Err() != nil {
			return
		}
		if _, perm := s.Permanent(); perm {
			return
		}
		attempt, err := s.spawn(ctx)
		if err != nil {
			if isPermanentExecError(err) {
				s.setPermanent(&UnsupportedReason{ReasonExecStartFailed,
					fmt.Sprintf("start %q: %v (binary missing or not executable; no retry)", s.exePath, err)})
				return
			}
			// 瞬态失败（资源暂不可用等）：按崩溃退避重试。
			s.restarts.Add(1)
			logger.Warn("exporter %q spawn failed (will retry): %v", s.name, err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = minDuration(backoff*2, s.backoffMax)
			continue
		}
		backoff = s.backoffBase // 启动成功后重置退避

		if !s.waitHealthy(ctx) {
			if ctx.Err() != nil {
				s.reap(attempt.exit)
				return
			}
			// 健康检查超时：子进程可能卡死/绑错地址 → 杀掉按崩溃处理。
			logger.Warn("exporter %q unhealthy after %s, killing pid %d for restart",
				s.name, s.healthWait, attempt.cmd.Process.Pid)
			_ = attempt.cmd.Process.Kill()
			s.reap(attempt.exit)
			close(attempt.fin)
			s.restarts.Add(1)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = minDuration(backoff*2, s.backoffMax)
			continue
		}
		s.ready.Store(true)
		logger.Info("exporter %q healthy, pid %d, url %s", s.name, attempt.cmd.Process.Pid, s.healthURL)

		select {
		case err := <-attempt.exit:
			// 子进程退出：ctx 取消属正常关停；否则崩溃重启。
			s.ready.Store(false)
			close(attempt.fin)
			if ctx.Err() != nil {
				return
			}
			s.restarts.Add(1)
			logger.Warn("exporter %q exited (pid %d), restarting: %v", s.name, attempt.cmd.Process.Pid, err)
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = minDuration(backoff*2, s.backoffMax)
		case <-ctx.Done():
			// 优雅退出：SIGTERM → 宽限 → SIGKILL（watcher 已在等 ctx）。
			s.ready.Store(false)
			s.reap(attempt.exit)
			close(attempt.fin)
			return
		}
	}
}

// spawnAttempt 是一次子进程尝试：exit 通道由 reaper goroutine 喂入
// （cmd.Wait 全程只被该 goroutine 调用），terminate 由 ctx watcher 执行。
type spawnAttempt struct {
	cmd  *exec.Cmd
	exit chan error
	fin  chan struct{} // 该次尝试结束（watcher 退出用，防泄漏）
}

func (s *Supervisor) spawn(ctx context.Context) (*spawnAttempt, error) {
	cmd := exec.Command(s.exePath, s.args...)
	cmd.Stdin = nil
	// 子进程 stdout/stderr 丢弃（上游 exporter 自身日志冗长；失败原因由
	// 健康检查与退出状态给出结构化记录）。
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	s.spawned.Add(1)
	s.mu.Lock()
	s.current = cmd
	s.pid = cmd.Process.Pid
	s.mu.Unlock()

	att := &spawnAttempt{cmd: cmd, exit: make(chan error, 1), fin: make(chan struct{})}
	// ctx watcher：取消 → SIGTERM → stop_grace 后 SIGKILL 兜底。
	// 管理循环在该次尝试结束（崩溃收走 / 正常关停）后 close(fin) 让本
	// watcher 退出，不逐次泄漏。
	go func() {
		select {
		case <-ctx.Done():
			p := cmd.Process
			if p == nil {
				return
			}
			_ = p.Signal(syscall.SIGTERM)
			time.AfterFunc(s.stopGrace, func() {
				_ = p.Signal(syscall.SIGKILL)
			})
		case <-att.fin:
		}
	}()
	// reaper：唯一调用 Wait 的 goroutine。
	go func() {
		att.exit <- cmd.Wait()
	}()
	return att, nil
}

// reap 等待子进程被回收（防僵尸；watcher 已负责信号升级）。
func (s *Supervisor) reap(exit chan error) {
	select {
	case <-exit:
	case <-time.After(s.stopGrace*2 + 5*time.Second):
		// 信号升级兜底已由 watcher 覆盖；此处只是最后一道防线。
	}
}

// waitHealthy 轮询健康检查直到 200 或超时（ctx 取消返回 false）。
func (s *Supervisor) waitHealthy(ctx context.Context) bool {
	deadline := time.Now().Add(s.healthWait)
	client := &http.Client{Timeout: s.scrapeTimeout}
	for {
		resp, err := client.Get(s.healthURL)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return true
			}
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		if !sleepCtx(ctx, s.healthPoll) {
			return false
		}
	}
}

// isPermanentExecError 判定 spawn 失败是否永久（缺失/权限）：
// 永久失败不重试（#97「不空转」），结构化 unsupported 后交上层诊断。
func isPermanentExecError(err error) bool {
	if errors.Is(err, exec.ErrNotFound) ||
		errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, os.ErrPermission) {
		return true
	}
	var execErr *exec.Error
	if errors.As(err, &execErr) {
		return true // LookPath 找不到可执行文件（exec.ErrNotFound 包装）
	}
	return false
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
