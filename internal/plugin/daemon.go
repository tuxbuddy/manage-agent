package plugin

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/oekit/logx"
)

// daemon 插件守护循环（issue #7）。
//
// 生命周期契约：daemon 插件不参与 cron 周期拉起，由 Manager 负责
// Start → Supervise → Stop：
//   - 启动：run_on_boot=true 时 supervisor 启动即拉起；否则等 RunNow /
//     SetEnabled(true) 显式启动；
//   - 崩溃恢复：异常退出按指数退避自动重启（1s 起步、上限 60s、连续
//     稳定运行 60s 归零）；熔断窗口内连续崩溃 5 次触发熔断，停止自动
//     重启并把 crashloop 状态暴露给控制面（防 crashloop 打满 CPU）；
//   - 优雅停机：SIGTERM → 等 ShutdownGrace 宽限期（卸载探针、flush 数据）
//     → 超时才 SIGKILL；enable=false / StopNow / Manager.Stop 全部走该协议。
//
// supervisor 是 daemon 生命周期的唯一属主：RunNow / StopNow / SetEnabled
// 通过 ops 通道向它发起同步操作，避免与崩溃重启路径竞争同一进程。
// lastRP 记录 supervisor 自己拉起的最后一个实例：监控循环
// （CleanupRunningPlugins）会从运行表摘掉已退出条目，supervisor 不能
// 因为条目被摘掉就漏掉一次崩溃。

// 退避与熔断参数。抽成变量便于测试在不拖慢套件的前提下注入短周期。
var (
	daemonBackoffInitial   = 1 * time.Second
	daemonBackoffMax       = 60 * time.Second
	daemonStableWindow     = 60 * time.Second // 连续稳定运行该时长后重置退避与熔断窗口
	daemonBreakerThreshold = 5                // 熔断窗口内崩溃次数阈值，达到即熔断
	daemonBreakerWindow    = 10 * time.Minute // 熔断计数窗口
)

// daemon 状态取值（经 Status.Status 暴露给控制面），只增不改。
const (
	// DaemonStateIdle 表示 daemon 已登记但尚未启动（run_on_boot=false）。
	DaemonStateIdle = "idle"
	// DaemonStateRunning 表示进程在跑。
	DaemonStateRunning = "running"
	// DaemonStateBackoff 表示崩溃后的退避等待，将自动重启。
	DaemonStateBackoff = "backoff"
	// DaemonStateCrashloop 表示触发熔断：不再自动重启，需要人工 RunNow。
	DaemonStateCrashloop = "crashloop"
)

// daemonOp 是 RunNow / StopNow 发给 supervisor 的同步操作。
type daemonOp struct {
	start bool       // true=启动，false=停止
	reply chan error // 完成回执（容量 1）
}

// daemonSupervisor 是单个 daemon 插件的守护循环。
type daemonSupervisor struct {
	plugin *Plugin
	mgr    *Manager
	log    logx.Logger

	stopCh chan struct{} // 关闭 = 要求优雅停止并退出（SetEnabled(false)/Manager.Stop）
	sync.Once
	ops  chan daemonOp
	done chan struct{} // loop 退出时关闭

	// state 与 lastRP 都由 mgr.Lock 保护（Snapshot 读取需持锁）。
	state  string
	lastRP *RunningPlugin
}

// launchDaemon 注册并启动一个 daemon 守护循环。
func (m *Manager) launchDaemon(plugin *Plugin) *daemonSupervisor {
	sup := &daemonSupervisor{
		plugin: plugin,
		mgr:    m,
		log:    m.log,
		stopCh: make(chan struct{}),
		ops:    make(chan daemonOp),
		done:   make(chan struct{}),
		state:  DaemonStateIdle,
	}
	m.daemons[plugin.Name] = sup
	m.daemonWG.Add(1)
	go sup.loop(m.daemonCtx)
	return sup
}

// requestStop 幂等地请求 supervisor 停止。
func (s *daemonSupervisor) requestStop() {
	s.Once.Do(func() { close(s.stopCh) })
}

// sendOp 同步发起一次启动/停止操作；supervisor 已退出时返回错误。
func (s *daemonSupervisor) sendOp(start bool) error {
	op := daemonOp{start: start, reply: make(chan error, 1)}
	select {
	case s.ops <- op:
	case <-s.done:
		return fmt.Errorf("daemon supervisor for %s has exited", s.plugin.Name)
	}
	select {
	case err := <-op.reply:
		return err
	case <-s.done:
		return fmt.Errorf("daemon supervisor for %s exited before replying", s.plugin.Name)
	}
}

// loop 是守护主循环。ctx 取消（agent 退出）与 stopCh（禁用/停机）都走
// 优雅停机协议。
func (s *daemonSupervisor) loop(ctx context.Context) {
	defer s.mgr.daemonWG.Done()
	defer close(s.done)

	if s.plugin.RunOnBoot {
		_ = s.startLocked()
	}

	var (
		backoff      = daemonBackoffInitial
		crashTimes   []time.Time
		breakerOpen  bool
		restartTimer *time.Timer
		timerC       <-chan time.Time
		// settled 记录已按崩溃结算过的实例：运行表条目被监控循环摘除前，
		// loop 可能多次看到同一个已退出实例，不能重复结算（否则退避与
		// 熔断计数虚高）。
		settled *RunningPlugin
	)
	// armRestart 安排一次退避后的自动重启。
	armRestart := func(delay time.Duration) {
		if restartTimer != nil {
			restartTimer.Stop()
		}
		restartTimer = time.NewTimer(delay)
		timerC = restartTimer.C
	}
	cancelRestart := func() {
		if restartTimer != nil {
			restartTimer.Stop()
			restartTimer = nil
			timerC = nil
		}
	}

	for {
		// 运行表里没有条目时回退到 lastRP：CleanupRunningPlugins 会摘掉
		// 已退出条目，但那次崩溃仍要由 supervisor 结算（触发退避重启）。
		s.mgr.Lock.Lock()
		rp := s.mgr.RunningPlugins[s.plugin.Name]
		if rp == nil {
			rp = s.lastRP
		}
		s.mgr.Lock.Unlock()

		// 实例已退出且不是我们主动停的：立即按崩溃结算。进程可能在
		// startLocked 与本轮循环之间就退出，不能只依赖 doneCh 触发。
		if rp != nil && rp != settled && rp.exited() && !rp.manualStop.Load() {
			settled = rp
			cancelRestart()
			exitErr := drainDone(rp)
			delay := s.handleCrash(rp, exitErr, &crashTimes, &breakerOpen, &backoff)
			if !breakerOpen {
				armRestart(delay)
			}
			continue
		}

		var doneCh <-chan error
		if rp != nil && !rp.exited() {
			doneCh = rp.doneCh
		}

		select {
		case <-ctx.Done():
			cancelRestart()
			s.gracefulStop()
			return
		case <-s.stopCh:
			cancelRestart()
			s.gracefulStop()
			return

		case op := <-s.ops:
			if op.start {
				// 人工显式启动视为对熔断的放行：清空熔断与退避状态。
				breakerOpen = false
				crashTimes = crashTimes[:0]
				backoff = daemonBackoffInitial
				settled = nil
				err := s.startLocked()
				if err != nil {
					// 启动失败按退避重试：enable / RunNow 表达的期望态是「运行中」。
					armRestart(backoff)
					backoff = nextBackoff(&backoff)
				}
				op.reply <- err
			} else {
				// 显式停止后绝不能再自动重启。
				cancelRestart()
				op.reply <- s.opStop()
			}

		case <-doneCh:
			// 进程退出：值或关闭信号都可能出现在这里（若 doneCh 的值已被
			// 停止路径消费，关闭信号同样代表已退出）。
			if rp == nil || rp == settled {
				continue
			}
			if rp.manualStop.Load() {
				// 我们主动停的（RunNow/StopNow 路径），不按崩溃处理。
				settled = rp
				continue
			}
			settled = rp
			cancelRestart()
			exitErr := drainDone(rp)
			delay := s.handleCrash(rp, exitErr, &crashTimes, &breakerOpen, &backoff)
			if !breakerOpen {
				armRestart(delay)
			}

		case <-timerC:
			cancelRestart()
			settled = nil
			_ = s.startLocked()
		}
	}
}

// drainDone 收割实例的退出结果（recordExit 已在发送前写入记录）。
// doneCh 未就绪时短暂等待，超时放弃（进程肯定已退出，不能阻塞守护循环）。
func drainDone(rp *RunningPlugin) error {
	select {
	case err, ok := <-rp.doneCh:
		if ok {
			return err
		}
		return nil
	case <-time.After(2 * time.Second):
		return nil
	}
}

// startLocked 启动 daemon 进程并登记运行表与 lastRP。启动期间被禁用时
// 返回错误；启动失败（如 exec 缺失）同样返回错误，由重启定时器按退避重试。
func (s *daemonSupervisor) startLocked() error {
	s.mgr.Lock.Lock()
	if rp, running := s.mgr.RunningPlugins[s.plugin.Name]; running && rp != nil && !rp.exited() {
		s.mgr.Lock.Unlock()
		s.setState(DaemonStateRunning)
		return nil
	}
	// 启动期间可能被禁用。
	select {
	case <-s.stopCh:
		s.mgr.Lock.Unlock()
		return errors.New("daemon disabled during start")
	default:
	}
	rp, err := s.mgr.RunPlugin(s.plugin)
	if err != nil {
		s.mgr.Lock.Unlock()
		s.setState(DaemonStateBackoff)
		s.log.Error("failed to start daemon plugin", "plugin", s.plugin.Name, logx.ErrKey, err)
		return err
	}
	s.mgr.RunningPlugins[s.plugin.Name] = rp
	s.lastRP = rp
	s.mgr.Lock.Unlock()
	s.setState(DaemonStateRunning)
	s.log.Info("daemon plugin started", "plugin", s.plugin.Name, "pid", rp.Pid)
	return nil
}

// opStop 是 StopNow 触发的同步优雅停止。停止失败时实例保留在运行表
// （与 cron 插件语义一致），错误如实返回。
func (s *daemonSupervisor) opStop() error {
	s.mgr.Lock.Lock()
	rp, running := s.mgr.RunningPlugins[s.plugin.Name]
	if rp == nil {
		rp = s.lastRP
	}
	s.mgr.Lock.Unlock()
	if !running || rp == nil || rp.exited() {
		return nil
	}
	return s.stopInstance(rp)
}

// stopInstance 优雅停止单个实例并从运行表摘除（成功时）。
func (s *daemonSupervisor) stopInstance(rp *RunningPlugin) error {
	rp.manualStop.Store(true)
	grace := s.plugin.ShutdownGrace()
	s.log.Info("gracefully stopping daemon plugin",
		"plugin", s.plugin.Name, "pid", rp.Pid, "grace", grace)
	err := rp.StopGracefully(grace)
	if err != nil {
		// 停止失败：保留在运行表里以便重试；错误如实返回（不谎报已停止）。
		s.log.Error("graceful stop failed", "plugin", s.plugin.Name, logx.ErrKey, err)
		return err
	}
	s.mgr.Lock.Lock()
	if cur := s.mgr.RunningPlugins[s.plugin.Name]; cur == rp {
		delete(s.mgr.RunningPlugins, s.plugin.Name)
	}
	if s.lastRP == rp {
		s.lastRP = nil
	}
	s.mgr.Lock.Unlock()
	s.setState(DaemonStateIdle)
	return nil
}

// gracefulStop 是 stopCh / ctx 取消路径：停掉当前进程后 supervisor 退出。
func (s *daemonSupervisor) gracefulStop() {
	s.mgr.Lock.Lock()
	rp := s.mgr.RunningPlugins[s.plugin.Name]
	if rp == nil {
		rp = s.lastRP
	}
	s.mgr.Lock.Unlock()
	if rp != nil && !rp.exited() {
		_ = s.stopInstance(rp)
		return
	}
	s.setState(DaemonStateIdle)
}

// handleCrash 记录一次崩溃、更新退避与熔断状态，返回本次应使用的退避时长。
func (s *daemonSupervisor) handleCrash(rp *RunningPlugin, exitErr error, crashTimes *[]time.Time, breakerOpen *bool, backoff *time.Duration) time.Duration {
	uptime := time.Since(rp.StartTime)
	s.mgr.recordCrash(s.plugin.Name, uptime, exitErr)
	now := time.Now()
	if uptime >= daemonStableWindow {
		// 稳定运行过：退避归零，历史崩溃不再计数。
		*backoff = daemonBackoffInitial
		*crashTimes = (*crashTimes)[:0]
	}
	*crashTimes = append(*crashTimes, now)
	windowStart := now.Add(-daemonBreakerWindow)
	pruned := (*crashTimes)[:0]
	for _, t := range *crashTimes {
		if t.After(windowStart) {
			pruned = append(pruned, t)
		}
	}
	*crashTimes = pruned

	if len(pruned) >= daemonBreakerThreshold {
		*breakerOpen = true
		s.setState(DaemonStateCrashloop)
		s.log.Error("daemon plugin crashloop detected; auto restart disabled",
			"plugin", s.plugin.Name,
			"crashes", len(pruned),
			"window", daemonBreakerWindow.String(),
			"hint", "restart manually via RunNow after fixing the plugin")
		return *backoff
	}

	delay := *backoff
	*backoff = nextBackoff(backoff)
	s.setState(DaemonStateBackoff)
	s.log.Warn("daemon plugin crashed; restarting with backoff",
		"plugin", s.plugin.Name,
		"uptime", uptime.Truncate(time.Millisecond).String(),
		"next_restart_in", delay.String(),
		"restarts", s.mgr.restartCount(s.plugin.Name))
	return delay
}

// nextBackoff 返回当前退避的下一档（指数递增，封顶 daemonBackoffMax）。
func nextBackoff(cur *time.Duration) time.Duration {
	next := *cur * 2
	if next > daemonBackoffMax {
		next = daemonBackoffMax
	}
	return next
}

// setState 在 mgr.Lock 下更新状态。
func (s *daemonSupervisor) setState(state string) {
	s.mgr.Lock.Lock()
	s.state = state
	s.mgr.Lock.Unlock()
}
