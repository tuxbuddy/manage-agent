package plugin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/oekit/logx"
	"github.com/oekit/pkg/timex/cron"
	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-plugins/sdk"
	"gopkg.in/yaml.v3"

	ekitconfig "github.com/oekit/core/config"
)

// RunningPlugin 表示一个正在运行中的插件实例，包含插件配置、
// 进程句柄、启动时间，以及用于接收进程退出信号的 doneCh。
type RunningPlugin struct {
	Plugin    *Plugin
	AbsPath   string
	Pid       int
	StartTime time.Time
	Cmd       *exec.Cmd

	// manualStop 标记「这次退出是管理面主动停止」：daemon 守护循环据此
	// 区分崩溃（自动重启）与显式停止（不重启）。
	manualStop atomic.Bool

	doneCh chan error
	log    logx.Logger
}

// RunRecord 记录插件最近一次执行的结果，供清单/控制面查询。
type RunRecord struct {
	LastRunAt    time.Time `json:"last_run_at,omitempty"`
	LastExitAt   time.Time `json:"last_exit_at,omitempty"`
	LastExitCode *int      `json:"last_exit_code,omitempty"`
	LastMessage  string    `json:"last_message,omitempty"`
	// RestartCount 是 daemon 插件崩溃自动重启的累计次数（issue #7，
	// 供控制面观测 crashloop 趋势）。
	RestartCount int `json:"restart_count,omitempty"`
}

// Status 是插件的只读快照：配置 + 运行状态 + 最近一次执行结果。
type Status struct {
	Name         string     `json:"name"`
	Version      string     `json:"version"`
	Description  string     `json:"description"`
	Cron         string     `json:"cron"`
	Timeout      int        `json:"timeout"`
	Enabled      bool       `json:"enabled"`
	RunOnBoot    bool       `json:"run_on_boot"`
	Mode         string     `json:"mode,omitempty"`
	Status       string     `json:"status"`
	Running      bool       `json:"running"`
	PID          int        `json:"pid,omitempty"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	LastRunAt    *time.Time `json:"last_run_at,omitempty"`
	LastExitCode *int       `json:"last_exit_code,omitempty"`
	LastMessage  string     `json:"last_message,omitempty"`
	RestartCount int        `json:"restart_count,omitempty"`
	// SDKVersion 是 manifest 声明的 SDK 协议版本（issue #6）；
	// 0 = 旧版插件（缺省兼容）。
	SDKVersion int `json:"sdk_version,omitempty"`
	// Capabilities 是 manifest 声明的插件能力（issue #6），随插件状态
	// 与清单上报给控制面，供权限判定与展示。
	Capabilities *sdk.Capabilities `json:"capabilities,omitempty"`
}

// Manager 是插件管理器，负责加载插件配置、按 cron 调度拉起插件进程、
// 并跟踪运行中的插件以便进行超时/退出回收。
type Manager struct {
	// Plugins 是已启用的插件，保持与旧行为一致；AllPlugins 包含禁用的插件，供清单/控制面展示。
	Plugins        map[string]*Plugin
	AllPlugins     map[string]*Plugin
	Lock           sync.Mutex
	RunningPlugins map[string]*RunningPlugin

	// opsMu 序列化插件生命周期操作（停止→拉起序列）。进程停止最长等待 3s，
	// 放在 opsMu 上而不是 Lock 上，避免阻塞 Snapshot/监控循环等只读路径。
	opsMu sync.Mutex

	// schedStops 记录每个已调度插件的退出开关（每插件一个调度 goroutine），
	// schedWG 供 Stop 等待全部调度循环退出。
	schedStops  map[string]context.CancelFunc
	schedWG     sync.WaitGroup
	recordMu    sync.Mutex
	records     map[string]RunRecord
	started     bool
	innerCancel context.CancelFunc
	log         logx.Logger

	// daemons 是 daemon 插件的守护循环表（issue #7）：daemon 不走 cron
	// 调度，启停/崩溃恢复/优雅停机全部经由 supervisor；daemonWG 供 Stop
	// 等待全部守护循环退出。daemonCtx 是守护循环的生命周期 context。
	daemons   map[string]*daemonSupervisor
	daemonWG  sync.WaitGroup
	daemonCtx context.Context

	// streamEnabled 来自 telemetry.bpf_stream.enabled（默认 false，#81）。
	// streamSink 由遥测管道注入；接线前的少量早期记录暂存在 streamPending。
	streamEnabled        bool
	streamMu             sync.Mutex
	streamSink           BPFStreamSink
	streamPending        []pendingStreamRecord
	streamPendingDropped int64
	streamDropWarned     bool
}

// NewPluginManager 扫描 config.PluginsConfDir 下的插件配置文件（yaml），
// 逐个反序列化并校验，成功且启用的插件会被加入 Plugins。
// 若已启用插件配置中 run_on_boot 为 true，首跑推迟到 Start() 时拉起（#109）；
// 禁用（enable=false）的插件仅登记到 AllPlugins 供查询与手动执行，不做任何自动启动；
// 同名插件重复会返回错误。
func NewPluginManager(config *config.Config, log logx.Logger) (*Manager, error) {
	pluginManager := &Manager{
		Plugins:        make(map[string]*Plugin),
		AllPlugins:     make(map[string]*Plugin),
		RunningPlugins: make(map[string]*RunningPlugin),
		schedStops:     make(map[string]context.CancelFunc),
		daemons:        make(map[string]*daemonSupervisor),
		records:        make(map[string]RunRecord),
		streamEnabled:  config != nil && config.Telemetry.BPFStream.Enabled,
		log:            log,
	}
	files, err := os.ReadDir(config.PluginsConfDir)
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		if file.IsDir() {
			continue
		}
		plugin := &Plugin{log: log}
		filePath := path.Join(config.PluginsConfDir, file.Name())
		content, err := os.ReadFile(filePath)
		if err != nil {
			log.Error("read plugin file failed", "plugin", plugin.Name, logx.ErrKey, err)
			continue
		}
		// 统一 oekit config 解码（ma#143）：${VAR} 展开 + 统一错误面；
		// 刻意不启用严格键面（lenient）——存量清单可能带站点自定义键，
		// 转严格会让带旧键的清单在启动扫描时被整体跳过。
		if err := ekitconfig.Unmarshal(content, plugin); err != nil {
			log.Error("plugin unmarshal failed", "plugin", plugin.Name, logx.ErrKey, err)
			continue
		}
		plugin.SourcePath = filePath

		if err := plugin.Validate(); err != nil {
			log.Error("validate plugin failed", "plugin", plugin.Name, logx.ErrKey, err)
			continue
		}

		_, ok := pluginManager.AllPlugins[plugin.Name]
		if ok {
			return nil, fmt.Errorf("plugin %s already exists", plugin.Name)
		}
		pluginManager.AllPlugins[plugin.Name] = plugin

		// enable 是自动启动的总开关：禁用插件既不执行 run_on_boot，也不注册 cron 调度，
		// 避免运行时被 SetEnabled(false) 停止的插件在 agent 重启后又被拉起。
		if !plugin.Enable {
			log.Info("Plugin is not enabled, skipping", "plugin", plugin.Name)
			continue
		}

		// run_on_boot 首跑不在构造期执行：HTTP 模式下插件数据 socket 要等
		// 注册完成后才由 httpreport.Run 启动，构造期拉起会让插件首跑拨号
		// 失败（#109）。统一推迟到 Start() 执行（由调用方在 socket 就绪后调用）。
		if plugin.RunOnBoot && plugin.IsDaemon() {
			log.Info("Loaded daemon plugin", "plugin", plugin.Name, "run_on_boot", true)
		}

		log.Info("Loaded plugin", "plugin", plugin.Name, "cron", plugin.Cron, "enable", plugin.Enable, "run_on_boot", plugin.RunOnBoot, "mode", plugin.Mode)
		pluginManager.Plugins[plugin.Name] = plugin
	}
	return pluginManager, nil
}

// Start 为所有启用的插件注册 cron 任务并启动调度器（daemon 插件改为
// 启动守护循环，不参与 cron），同时拉起插件监控 goroutine 定期回收
// 超时/已退出的插件。
// 对于 cron 常驻进程（timeout < 0）如果已在运行则不重复拉起；
// 其他 cron 插件在本轮调度前会先尝试停止上一轮实例。
func (m *Manager) Start() {
	// 先建守护循环的 ctx，再置 started 并逐个启动调度/守护循环：
	// goroutine 一旦起来到点即触发，与旧实现「先注册、引擎启动后才可
	// 触发」的外部语义保持一致。
	ctxt, cancel := context.WithCancel(context.Background())
	m.innerCancel = cancel
	m.daemonCtx = ctxt

	m.Lock.Lock()
	m.started = true
	for _, plugin := range m.Plugins {
		if !plugin.Enable {
			continue
		}
		if plugin.IsDaemon() {
			// daemon：run_on_boot=true 的插件由守护循环启动即拉起，
			// 其余等待 RunNow / SetEnabled(true) 显式启动。
			m.launchDaemon(plugin)
			continue
		}
		if err := m.schedulePlugin(plugin); err != nil {
			m.log.Error("Failed to schedule plugin", "plugin", plugin.Name, logx.ErrKey, err)
		}
	}
	// cron 类型 run_on_boot 首跑：推迟到 Start()（HTTP 模式下由 httpreport.Run
	// 在插件数据 socket 就绪后调用），避免首跑拨号 socket 失败退出（#109）。
	for _, plugin := range m.Plugins {
		if !plugin.Enable || plugin.IsDaemon() || !plugin.RunOnBoot {
			continue
		}
		rp, err := m.RunPlugin(plugin)
		if err != nil {
			m.log.Error("Failed to run plugin on boot", "plugin", plugin.Name, logx.ErrKey, err)
			continue
		}
		m.RunningPlugins[plugin.Name] = rp
		m.log.Info("Running plugin on boot", "plugin", plugin.Name)
	}
	m.Lock.Unlock()

	m.LaunchPluginMonitor(ctxt)
}

// schedulePlugin 为插件启动调度 goroutine；调用方需持有 m.Lock。
// 表达式在 Validate 已收敛为 5 段方言，这里只负责解析与循环托管。
func (m *Manager) schedulePlugin(plugin *Plugin) error {
	sched, err := cron.Parse(plugin.Cron)
	if err != nil {
		return fmt.Errorf("parse cron %q: %w", plugin.Cron, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.schedStops[plugin.Name] = cancel
	m.schedWG.Add(1)
	go m.runScheduleLoop(ctx, plugin, sched, plugin.jitter)
	return nil
}

// runScheduleLoop 是单个插件的调度循环：Schedule.Next 严格晚于入参
// （pkg/timex/cron 的夏令时/回拨活性保证），到点追加固定抖动后回调。
// 抖动来自旧 6 段表达式的随机秒位（进程生命周期内固定），错峰语义等价。
func (m *Manager) runScheduleLoop(ctx context.Context, plugin *Plugin, sched cron.Schedule, jitter time.Duration) {
	defer m.schedWG.Done()
	for {
		now := time.Now()
		wait := sched.Next(now).Add(jitter).Sub(now)
		if wait <= 0 {
			// 防御：jitter 溢出到下一槽位时 Next+抖动可能落回过去，立即重算。
			wait = time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			m.runScheduled(plugin)
		}
	}
}

// runScheduled 是 cron 回调：停止上一轮实例（常驻进程除外）后拉起新一轮。
// 停止进程（最长 3s）发生在 opsMu 上，Lock 只保护状态表读写。
func (m *Manager) runScheduled(plugin *Plugin) {
	if plugin.IsDaemon() {
		// daemon 不参与 cron 周期拉起（issue #7）：生命周期由守护循环接管。
		return
	}
	m.opsMu.Lock()
	defer m.opsMu.Unlock()

	m.Lock.Lock()
	if !plugin.Enable {
		m.Lock.Unlock()
		return
	}
	rp, ok := m.RunningPlugins[plugin.Name]
	resident := ok && rp.Plugin.Timeout < 0 // 常驻进程仍在运行，不重复拉起
	if ok && !resident {
		delete(m.RunningPlugins, plugin.Name)
	}
	m.Lock.Unlock()
	if resident {
		m.log.Debug("Plugin is already running", "plugin", plugin.Name)
		return
	}
	if ok {
		if err := rp.Stop(); err != nil {
			m.log.Error("Failed to stop plugin", "plugin", plugin.Name, logx.ErrKey, err)
			// 停止失败：保留跟踪（旧实例可能还在跑），并且不拉起新实例，
			// 避免同一插件多实例并发。
			m.Lock.Lock()
			m.RunningPlugins[plugin.Name] = rp
			m.Lock.Unlock()
			return
		}
	}
	m.Lock.Lock()
	// 停止期间可能被禁用，重新检查。
	if !plugin.Enable {
		m.Lock.Unlock()
		return
	}
	m.log.Info("Running plugin", "plugin", plugin.Name)
	newRp, err := m.RunPlugin(plugin)
	if err == nil {
		m.RunningPlugins[plugin.Name] = newRp
	}
	m.Lock.Unlock()
	if err != nil {
		m.log.Error("Failed to run plugin", "plugin", plugin.Name, logx.ErrKey, err)
	}
}

// RunNow 立即执行一次指定插件；cron 常驻插件与 daemon 已在运行时返回错误。
// daemon 插件经其守护循环启动（含熔断复位），守护循环尚未启动时（Manager
// 尚未 Start，测试路径）直接拉起一次，不参与守护。
func (m *Manager) RunNow(name string) error {
	m.opsMu.Lock()
	defer m.opsMu.Unlock()

	m.Lock.Lock()
	plugin, ok := m.AllPlugins[name]
	if !ok {
		m.Lock.Unlock()
		return fmt.Errorf("plugin %s not found", name)
	}
	if plugin.IsDaemon() {
		sup, haveSup := m.daemons[name]
		rp, running := m.RunningPlugins[name]
		m.Lock.Unlock()
		if haveSup {
			return sup.sendOp(true)
		}
		if running && rp != nil && !rp.exited() {
			return fmt.Errorf("plugin %s is already running", name)
		}
		newRp, err := m.RunPlugin(plugin)
		if err == nil {
			m.Lock.Lock()
			m.RunningPlugins[name] = newRp
			m.Lock.Unlock()
		}
		return err
	}
	rp, running := m.RunningPlugins[name]
	if running && rp.Plugin.Timeout < 0 {
		m.Lock.Unlock()
		return fmt.Errorf("plugin %s is already running", name)
	}
	if running {
		delete(m.RunningPlugins, name)
	}
	m.Lock.Unlock()

	if running {
		if err := rp.Stop(); err != nil {
			return err
		}
	}

	m.Lock.Lock()
	newRp, err := m.RunPlugin(plugin)
	if err == nil {
		m.RunningPlugins[name] = newRp
	}
	m.Lock.Unlock()
	return err
}

// StopNow 停止指定插件的当前运行实例；未运行时视为成功。
// daemon 插件经守护循环走优雅停机协议（SIGTERM → 宽限 → SIGKILL）。
func (m *Manager) StopNow(name string) error {
	m.opsMu.Lock()
	defer m.opsMu.Unlock()

	m.Lock.Lock()
	sup, haveSup := m.daemons[name]
	rp, ok := m.RunningPlugins[name]
	if ok && !haveSup {
		delete(m.RunningPlugins, name)
	}
	m.Lock.Unlock()

	if haveSup {
		return sup.sendOp(false)
	}
	if !ok {
		return nil
	}
	if rp.Plugin.IsDaemon() {
		// 守护循环尚未启动（Manager 未 Start，测试路径）：直接优雅停止。
		rp.manualStop.Store(true)
		if err := rp.StopGracefully(rp.Plugin.ShutdownGrace()); err != nil {
			m.Lock.Lock()
			m.RunningPlugins[name] = rp
			m.Lock.Unlock()
			return err
		}
		return nil
	}
	if err := rp.Stop(); err != nil {
		// 停止失败：把实例放回运行表，后续仍可重试、退出时也能回收；
		// 但错误必须如实返回，不能向控制面上报「已停止」。
		m.Lock.Lock()
		m.RunningPlugins[name] = rp
		m.Lock.Unlock()
		return err
	}
	return nil
}

// Reload 从磁盘重新读取指定插件的 YAML 配置并在进程内热重载该插件：
//   - 仅重启目标插件实例（daemon 走优雅停机后由新 supervisor 拉起），
//     不退出 agent 进程、不影响其他插件；
//   - 配置解析/校验失败时不改动当前运行实例（错误如实返回）；
//   - enable=false 时只停止并禁用，不拉起新实例；
//   - cron 插件按新配置重新注册调度，原先运行中或 run_on_boot 时立即拉起。
func (m *Manager) Reload(name string) error {
	m.opsMu.Lock()
	defer m.opsMu.Unlock()

	m.Lock.Lock()
	old, ok := m.AllPlugins[name]
	if !ok {
		m.Lock.Unlock()
		return fmt.Errorf("plugin %s not found", name)
	}
	sourcePath := old.SourcePath
	m.Lock.Unlock()
	if strings.TrimSpace(sourcePath) == "" {
		return fmt.Errorf("plugin %s has no source config file", name)
	}
	content, err := os.ReadFile(sourcePath)
	if err != nil {
		return fmt.Errorf("read plugin config: %w", err)
	}
	fresh := &Plugin{log: m.log}
	// 统一 oekit config 解码（ma#143，lenient 口径同启动扫描）。
	if err := ekitconfig.Unmarshal(content, fresh); err != nil {
		return fmt.Errorf("parse plugin config: %w", err)
	}
	fresh.SourcePath = sourcePath
	if fresh.Name != name {
		return fmt.Errorf("config name %q does not match plugin %q", fresh.Name, name)
	}
	if err := fresh.Validate(); err != nil {
		return fmt.Errorf("validate plugin config: %w", err)
	}

	// 1) 先停止旧实例/旧 supervisor（不持有 m.Lock，允许其完成优雅停机）。
	m.Lock.Lock()
	sup := m.daemons[name]
	rp := m.RunningPlugins[name]
	wasRunning := rp != nil && !rp.exited()
	m.Lock.Unlock()
	if sup != nil {
		sup.requestStop()
		<-sup.done
	} else if rp != nil && !rp.exited() {
		rp.manualStop.Store(true)
		var stopErr error
		if rp.Plugin.IsDaemon() {
			stopErr = rp.StopGracefully(rp.Plugin.ShutdownGrace())
		} else {
			stopErr = rp.Stop()
		}
		if stopErr != nil {
			return stopErr
		}
	}

	// 2) 替换配置与状态表；之后按新配置启动（仅当 manager 已 Start）。
	m.Lock.Lock()
	if cur := m.daemons[name]; cur == sup {
		delete(m.daemons, name)
	}
	if cur, exists := m.RunningPlugins[name]; exists && (cur == rp || cur.exited()) {
		delete(m.RunningPlugins, name)
	}
	if cancel, exists := m.schedStops[name]; exists {
		cancel()
		delete(m.schedStops, name)
	}
	m.AllPlugins[name] = fresh
	if fresh.Enable {
		m.Plugins[name] = fresh
	} else {
		delete(m.Plugins, name)
	}
	started := m.started
	if !fresh.Enable || !started {
		m.Lock.Unlock()
		m.log.Info("plugin config reloaded (not started)", "plugin", name, "enable", fresh.Enable)
		return nil
	}
	shouldStart := fresh.RunOnBoot || wasRunning
	if fresh.IsDaemon() {
		newSup := m.launchDaemon(fresh)
		m.Lock.Unlock()
		if shouldStart {
			if err := newSup.sendOp(true); err != nil {
				return err
			}
		}
		m.log.Info("plugin config reloaded", "plugin", name, "mode", fresh.Mode, "started", shouldStart)
		return nil
	}
	if err := m.schedulePlugin(fresh); err != nil {
		m.Lock.Unlock()
		return fmt.Errorf("schedule plugin: %w", err)
	}
	m.Lock.Unlock()
	if shouldStart {
		newRp, err := m.RunPlugin(fresh)
		if err != nil {
			return err
		}
		m.Lock.Lock()
		m.RunningPlugins[name] = newRp
		m.Lock.Unlock()
	}
	m.log.Info("plugin config reloaded", "plugin", name, "mode", fresh.Mode, "started", shouldStart)
	return nil
}

// SetEnabled 修改插件启用状态并回写配置文件；禁用时会移除 cron 任务并停止运行实例。
func (m *Manager) SetEnabled(name string, enabled bool) error {
	m.opsMu.Lock()
	defer m.opsMu.Unlock()

	m.Lock.Lock()
	plugin, ok := m.AllPlugins[name]
	if !ok {
		m.Lock.Unlock()
		return fmt.Errorf("plugin %s not found", name)
	}
	if plugin.Enable == enabled {
		m.Lock.Unlock()
		return nil
	}
	if plugin.SourcePath == "" {
		m.Lock.Unlock()
		return fmt.Errorf("plugin %s has no source config file", name)
	}
	if err := persistEnabled(plugin.SourcePath, enabled); err != nil {
		m.Lock.Unlock()
		return fmt.Errorf("persist plugin config: %w", err)
	}
	plugin.Enable = enabled
	if plugin.IsDaemon() {
		return m.setDaemonEnabledLocked(name, plugin, enabled)
	}
	var stopped *RunningPlugin
	if enabled {
		m.Plugins[name] = plugin
		if m.started {
			if err := m.schedulePlugin(plugin); err != nil {
				plugin.Enable = false
				delete(m.Plugins, name)
				_ = persistEnabled(plugin.SourcePath, false)
				m.Lock.Unlock()
				return fmt.Errorf("schedule plugin: %w", err)
			}
		}
		m.Lock.Unlock()
		return nil
	}
	delete(m.Plugins, name)
	if cancel, ok := m.schedStops[name]; ok {
		cancel()
		delete(m.schedStops, name)
	}
	if rp, running := m.RunningPlugins[name]; running {
		delete(m.RunningPlugins, name)
		stopped = rp
	}
	m.Lock.Unlock()
	if stopped != nil {
		if err := stopped.Stop(); err != nil {
			// 停止失败：保留在运行表里以便重试；错误如实返回给控制面，
			// 不谎报「已停止」。
			m.Lock.Lock()
			m.RunningPlugins[name] = stopped
			m.Lock.Unlock()
			return err
		}
	}
	return nil
}

// setDaemonEnabledLocked 处理 daemon 插件的启停热切换（调用方持有 m.Lock）：
//   - enable：登记并启动守护循环（守护循环立即拉起进程，表达「期望运行」），
//     启动失败按退避自动重试；首次启动失败的错误如实返回；
//   - disable：摘除登记并请求守护循环优雅停机，等待其退出；宽限窗口后
//     进程仍在则如实报错，不谎报「已停止」。
func (m *Manager) setDaemonEnabledLocked(name string, plugin *Plugin, enabled bool) error {
	if enabled {
		m.Plugins[name] = plugin
		var sup *daemonSupervisor
		if m.started {
			sup = m.launchDaemon(plugin)
		}
		m.Lock.Unlock()
		if sup != nil {
			// 首次启动失败只返回错误（守护循环会继续按退避重试），
			// 不回滚 enable：daemon 的期望态是「运行中」。
			if err := sup.sendOp(true); err != nil {
				m.log.Error("daemon start after enable failed; supervisor will retry with backoff",
					"plugin", name, logx.ErrKey, err)
				return err
			}
		}
		return nil
	}
	delete(m.Plugins, name)
	var supDone chan struct{}
	if sup, ok := m.daemons[name]; ok {
		sup.requestStop()
		delete(m.daemons, name)
		supDone = sup.done
	}
	m.Lock.Unlock()
	if supDone != nil {
		// 等待守护循环完成优雅停机（SIGTERM → 宽限 → SIGKILL）。
		timer := time.NewTimer(plugin.ShutdownGrace() + 10*time.Second)
		select {
		case <-supDone:
		case <-timer.C:
			m.log.Warn("daemon supervisor did not exit in time", "plugin", name)
		}
		timer.Stop()
	}
	// 同步兜底：守护循环已退出（或超时）而实例仍在运行时，disable 必须
	// 当场停掉它，不能把「期望停止」悬置给下一个事件循环。
	m.Lock.Lock()
	rp, still := m.RunningPlugins[name]
	m.Lock.Unlock()
	if still && rp != nil && !rp.exited() {
		rp.manualStop.Store(true)
		if err := rp.StopGracefully(plugin.ShutdownGrace()); err != nil {
			// 停止失败：保留在运行表以便重试，错误如实返回。
			return err
		}
		m.Lock.Lock()
		if cur := m.RunningPlugins[name]; cur == rp {
			delete(m.RunningPlugins, name)
		}
		m.Lock.Unlock()
	}
	m.Lock.Lock()
	defer m.Lock.Unlock()
	if rp, still := m.RunningPlugins[name]; still && rp != nil && !rp.exited() {
		return fmt.Errorf("daemon %s is still running after graceful stop window", name)
	}
	return nil
}

// Snapshot 返回全部插件（含禁用）的只读快照，按名称排序。
func (m *Manager) Snapshot() []Status {
	m.Lock.Lock()
	defer m.Lock.Unlock()
	m.recordMu.Lock()
	defer m.recordMu.Unlock()
	all := m.AllPlugins
	if len(all) == 0 {
		all = m.Plugins
	}
	names := make([]string, 0, len(all))
	for name := range all {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]Status, 0, len(names))
	for _, name := range names {
		plugin := all[name]
		status := Status{
			Name: plugin.Name, Version: plugin.Version, Description: plugin.Description,
			Cron: plugin.Cron, Timeout: plugin.Timeout, Enabled: plugin.Enable,
			RunOnBoot: plugin.RunOnBoot, Mode: plugin.Mode, Status: "idle",
			SDKVersion:   plugin.SDKVersion,
			Capabilities: plugin.Capabilities,
		}
		if record, ok := m.records[name]; ok {
			if !record.LastRunAt.IsZero() {
				t := record.LastRunAt
				status.LastRunAt = &t
			}
			status.LastExitCode = record.LastExitCode
			status.LastMessage = record.LastMessage
			status.RestartCount = record.RestartCount
		}
		// 状态优先级：运行中 > 已禁用（运维声明的期望态，优先于历史退出码）
		// > daemon 守护态（backoff/crashloop/idle）> failed（仅对启用中且
		// 不受守护的插件，用最近一次非零退出码判定）。
		if rp, ok := m.RunningPlugins[name]; ok && rp != nil && !rp.exited() {
			status.Running = true
			status.PID = rp.Pid
			t := rp.StartTime
			status.StartedAt = &t
			status.Status = "running"
		} else if !plugin.Enable {
			status.Status = "disabled"
		} else if sup, ok := m.daemons[name]; ok {
			// daemon 未在运行：暴露守护状态（backoff = 将自动重启；
			// crashloop = 已熔断，需要人工介入；idle = 等待显式启动）。
			switch sup.state {
			case DaemonStateBackoff, DaemonStateCrashloop, DaemonStateIdle:
				status.Status = sup.state
			}
		} else if status.LastExitCode != nil && *status.LastExitCode != 0 {
			status.Status = "failed"
		}
		out = append(out, status)
	}
	return out
}

// persistEnabled 以 yaml.Node 方式仅更新 enable 字段，尽量保留原有注释与顺序。
func persistEnabled(path string, enabled bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("%s is not a yaml mapping", path)
	}
	mapping := doc.Content[0]
	value := "false"
	if enabled {
		value = "true"
	}
	node := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: value}
	replaced := false
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == "enable" {
			mapping.Content[i+1] = node
			replaced = true
			break
		}
	}
	if !replaced {
		mapping.Content = append(mapping.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "enable"}, node)
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return err
	}
	// 写前完整解码校验走 oekit config（ma#143）：Node 翻转只保证结构，
	// 这里确认回写产物仍是可解码的合法清单（enable 翻转不得破坏键面形态）。
	var check Plugin
	if err := ekitconfig.Unmarshal(out, &check); err != nil {
		return fmt.Errorf("post-edit manifest invalid: %w", err)
	}
	return os.WriteFile(path, out, info.Mode().Perm())
}

// LaunchPluginMonitor 在后台 goroutine 中以 1 秒为周期调用 CleanupRunningPlugins，
// ctxt 被取消后 goroutine 将退出。
func (m *Manager) LaunchPluginMonitor(ctxt context.Context) {
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				m.CleanupRunningPlugins()
			case <-ctxt.Done():
				m.log.Info("PluginManagerMonitor exited")
				return
			}
		}
	}()
}

// Stop 停止调度循环（等待全部退出）、请求所有 daemon 守护循环优雅停机
// （SIGTERM → 宽限 → SIGKILL）、逐个停止残余运行中的插件，并取消插件监控循环。
func (m *Manager) Stop() {
	m.log.Info("Stopping plugin manager")
	// 取消所有调度循环并等待退出（in-flight 的 runScheduled 不受影响，
	// 与旧 cron.Stop 只挡未来触发的语义一致）。
	for _, cancel := range m.schedStops {
		cancel()
	}
	m.schedWG.Wait()

	// daemon：请求守护循环优雅停机并等待退出；supervisor 会移除运行表条目。
	m.Lock.Lock()
	sups := make([]*daemonSupervisor, 0, len(m.daemons))
	for _, sup := range m.daemons {
		sups = append(sups, sup)
	}
	m.Lock.Unlock()
	for _, sup := range sups {
		sup.requestStop()
	}
	m.daemonWG.Wait()

	// 退出所有正在执行的插件（cron 残余；daemon 已由守护循环停掉）。
	// 与上面 daemon 段同口径：先在锁下对运行表取快照再放锁遍历——
	// 监控循环要等末尾 innerCancel 才退出，直接遍历原表会与
	// CleanupRunningPlugins 的删除并发（#116，-race/运行时均可能 fatal）。
	m.Lock.Lock()
	rps := make([]*RunningPlugin, 0, len(m.RunningPlugins))
	for _, rp := range m.RunningPlugins {
		rps = append(rps, rp)
	}
	m.Lock.Unlock()
	for _, rp := range rps {
		if err := rp.Stop(); err != nil {
			m.log.Error("Failed to stop plugin on shutdown", "plugin", rp.Plugin.Name, logx.ErrKey, err)
		}
	}

	if m.innerCancel != nil {
		m.innerCancel()
	}
}

// RunPlugin 在独立进程组中拉起插件子进程（Setpgid=true，
// 以便后续使用负 PID kill能一次性清理整个进程组），
// 并启动一个 goroutine 等待进程退出、将 error 写入 doneCh 以供后续回收。
// 插件配置了 run_as_uid/run_as_gid 时按该身份降权运行（issue #5：
// 普通采集进程不以特权运行；需要特权的探针类插件留空即继承 agent 身份）。
func (m *Manager) RunPlugin(plugin *Plugin) (*RunningPlugin, error) {
	cmd := exec.Command(plugin.ExecPath, plugin.ResolvedArgs()...)
	cmd.SysProcAttr = buildSysProcAttr(plugin)
	// 插件清单路径经环境变量传给子进程（r31）：插件可据此读取清单内的
	// 自定义配置段（如 relay 插件的 relay: 段），无需在 args 烘焙绝对路径。
	if plugin.SourcePath != "" {
		cmd.Env = append(os.Environ(), "MANAGE_PLUGIN_CONFIG="+plugin.SourcePath)
	}

	// 常驻插件事件流接管（#81）：开关关闭时完全不碰 cmd.Stdout（不创建
	// 管道/读 goroutine，零增量开销，行为与历史逐字节一致）；开启时仅对
	// 常驻插件接管，os/exec 的拷贝 goroutine 在 Wait 前排空所有 stdout 行。
	var streamWriter *bpfStreamWriter
	if m.streamEnabled && plugin.Enable && isResidentPlugin(plugin) {
		streamWriter = newBPFStreamWriter(plugin.Name, plugin.Version, m.log, m.handleStreamRecord)
		cmd.Stdout = streamWriter
	}

	startTime := time.Now()
	err := cmd.Start()
	if err != nil {
		m.log.Error("Failed to start plugin", "plugin", plugin.Name, logx.ErrKey, err)
		return nil, err
	}

	rp := &RunningPlugin{Plugin: plugin, Pid: cmd.Process.Pid, StartTime: startTime, Cmd: cmd,
		doneCh: make(chan error), log: m.log}
	m.recordStart(plugin.Name, startTime)

	// 启动一个goroutine，等待返回，将error写入doneCh，用于回收进程
	go func() {
		err := rp.Cmd.Wait()
		// Wait 已等待 stdout 拷贝 goroutine 排空：立刻刷出该插件未满窗批次，
		// 最后窗口事件不必等批量化定时器。
		if streamWriter != nil {
			m.flushStream(plugin.Name)
		}
		m.recordExit(plugin.Name, err)
		rp.doneCh <- err
		close(rp.doneCh)
	}()
	return rp, nil
}

// buildSysProcAttr 构造插件子进程的进程属性：独立进程组 + 可选的降权
// 身份。uid/gid 只做声明与构造，真正的 setuid 由 os/exec 在 fork 后执行；
// 非 root 的 agent 设置降权身份会启动失败（该错误会原样上抛给调用方）。
func buildSysProcAttr(p *Plugin) *syscall.SysProcAttr {
	attr := &syscall.SysProcAttr{Setpgid: true}
	if p.RunAsUID == nil && p.RunAsGid == nil {
		return attr
	}
	cred := &syscall.Credential{}
	if p.RunAsUID != nil {
		cred.Uid = uint32(*p.RunAsUID)
		// 只声明 UID 时按 service 用户惯例取 gid = uid。
		if p.RunAsGid != nil {
			cred.Gid = uint32(*p.RunAsGid)
		} else {
			cred.Gid = cred.Uid
		}
	} else if p.RunAsGid != nil {
		cred.Gid = uint32(*p.RunAsGid)
	}
	attr.Credential = cred
	return attr
}

func (m *Manager) recordStart(name string, at time.Time) {
	m.recordMu.Lock()
	defer m.recordMu.Unlock()
	if m.records == nil {
		m.records = make(map[string]RunRecord)
	}
	record := m.records[name]
	record.LastRunAt = at
	m.records[name] = record
}

func (m *Manager) recordExit(name string, err error) {
	m.recordMu.Lock()
	defer m.recordMu.Unlock()
	if m.records == nil {
		m.records = make(map[string]RunRecord)
	}
	record := m.records[name]
	record.LastExitAt = time.Now()
	if err == nil {
		code := 0
		record.LastExitCode = &code
		record.LastMessage = "exited normally"
	} else {
		record.LastMessage = err.Error()
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code := exitErr.ExitCode()
			record.LastExitCode = &code
		} else {
			record.LastExitCode = nil
		}
	}
	m.records[name] = record
}

// recordCrash 累计 daemon 崩溃重启次数（供控制面观测 crashloop 趋势）。
// 退出原因由 recordExit 先行写入，这里不覆盖 LastMessage。
func (m *Manager) recordCrash(name string, _ time.Duration, exitErr error) {
	m.recordMu.Lock()
	defer m.recordMu.Unlock()
	if m.records == nil {
		m.records = make(map[string]RunRecord)
	}
	record := m.records[name]
	record.RestartCount++
	if record.LastMessage == "" {
		if exitErr != nil {
			record.LastMessage = "crashed: " + exitErr.Error()
		} else {
			record.LastMessage = "crashed"
		}
	}
	m.records[name] = record
}

// restartCount 读取 daemon 的崩溃重启计数。
func (m *Manager) restartCount(name string) int {
	m.recordMu.Lock()
	defer m.recordMu.Unlock()
	return m.records[name].RestartCount
}

// StopPlugin 停止指定插件的当前运行实例。
// 该插件当前未运行时返回错误。
func (m *Manager) StopPlugin(plugin *Plugin) error {
	m.Lock.Lock()
	defer m.Lock.Unlock()
	rp, ok := m.RunningPlugins[plugin.Name]
	if !ok {
		return fmt.Errorf("plugin %s is not running", plugin.Name)
	}
	return rp.Stop()
}

// CleanupRunningPlugins 遍历 RunningPlugins，回收以下两类插件：
//   - 进程已退出（IsExited）的，直接从表中删除；
//   - 已超时或 ProcessState 已退出的，先调用 Stop 再删除。
//
// 该方法在插件监控循环中被周期性调用。
func (m *Manager) CleanupRunningPlugins() {
	m.Lock.Lock()
	defer m.Lock.Unlock()
	for _, rp := range m.RunningPlugins {
		// 进程已退出，清理掉
		if rp.exited() {
			delete(m.RunningPlugins, rp.Plugin.Name)
			continue
		}
		if rp.Plugin.IsDaemon() {
			// daemon 不受超时回收（issue #7）：生命周期由守护循环接管，
			// 这里只负责摘除已退出条目（supervisor 依赖 lastRP 结算崩溃）。
			continue
		}
		if rp.IsTimeout() {
			m.log.Info("plugin timeout, stopping",
				"plugin", rp.Plugin.Name,
				"pid", rp.Pid,
				"start_time", rp.StartTime)
			if err := rp.Stop(); err != nil {
				// 停止失败：保留在表里，等下一轮监控重试。
				m.log.Error("Failed to stop plugin", "plugin", rp.Plugin.Name, logx.ErrKey, err)
				continue
			}
			delete(m.RunningPlugins, rp.Plugin.Name)
			m.log.Info("Successfully stopped plugin", "plugin", rp.Plugin.Name)
		}
	}
}

// scriptInterpreters 是脚本插件进程实际运行的解释器的可执行文件名。插件的 exec_path 是脚本时，
// /proc/<pid>/exe 指向解释器而不是插件本身，需要再通过脚本文件描述符确认。
// 按文件名而不是完整路径匹配：同一个解释器在 merged-usr 系统（/usr/bin/bash）与
// 非 merged-usr 系统（/bin/bash）上路径不同；Debian 系的 sh 是 dash（/usr/bin/dash），
// Alpine 的 sh 是 busybox（/bin/busybox）。
var scriptInterpreters = map[string]bool{
	"bash":    true,
	"sh":      true,
	"dash":    true,
	"busybox": true,
}

// scriptFDs 是解释器保存脚本文件的描述符：bash 用 255，dash / busybox ash 用 10。
var scriptFDs = []string{"255", "10"}

// procRoot 是 procfs 的挂载点。抽成变量是为了让「/proc 读不到」这条路径
// 可以在测试里被确定性地复现，不依赖运行环境的实际挂载情况。
var procRoot = "/proc"

// Stop 尝试安全地停止插件进程组。
//
// 语义（manage-agent#24）：**只有确认插件确实停了才返回 nil**。
//   - 插件进程已经退出（ProcessState 已回收 / doneCh 已关闭 / kill(pid,0) 返回 ESRCH）
//     → 确实已停止，返回 nil；
//   - 进程仍在运行，但无法确认它就是本插件（/proc 读不到、脚本路径不匹配、
//     exe 与目标不一致）→ 返回带原因的 error，**绝不静默返回成功**：调用方
//     （SetEnabled / StopNow / runScheduled）必须知道「没停掉」，否则会向控制面
//     上报「已停止」，还可能继续拉起新实例。
//
// 为防误杀，会先通过 /proc/<pid>/exe 符号链双重检查目标进程（见
// verifyProcessIdentity），身份确认后向负 PID 发送 SIGKILL。
//
// 杀死后最多等待 3 秒 cmd.Wait 返回，超时会主动调用 Process.Kill 避免 goroutine 泄露。
func (rp *RunningPlugin) Stop() error {
	rp.log.Info("Stopping plugin", "plugin", rp.Plugin.Name)

	stopped, err := rp.verifyProcessIdentity()
	if err != nil {
		return err
	}
	if stopped {
		return nil
	}
	return rp.killProcessGroup()
}

// StopGracefully 是 daemon 插件的优雅停机协议（issue #7）：身份核验通过后
// 先向进程组发送 SIGTERM，给插件留出卸载探针、flush 聚合数据、自行退出的
// 宽限窗口；超时未退出才走 SIGKILL 兜底。身份核验与 Stop() 完全一致：
// 无法确认身份绝不发送任何信号。
func (rp *RunningPlugin) StopGracefully(grace time.Duration) error {
	rp.log.Info("Gracefully stopping plugin", "plugin", rp.Plugin.Name, "grace", grace)

	stopped, err := rp.verifyProcessIdentity()
	if err != nil {
		return err
	}
	if stopped {
		return nil
	}
	if grace <= 0 {
		return rp.killProcessGroup()
	}
	if err := syscall.Kill(-rp.Pid, syscall.SIGTERM); err != nil {
		// 信号发送失败：进程可能刚好在这段窗口里退出。
		if rp.exited() {
			return nil
		}
		return fmt.Errorf("failed to send SIGTERM to plugin %s, error: %v", rp.Plugin.Name, err)
	}
	select {
	case <-rp.doneCh:
		// 插件在宽限期内自行退出（清理完成）。
		return nil
	case <-time.After(grace):
		rp.log.Warn("plugin did not exit within grace period; killing process group",
			"plugin", rp.Plugin.Name, "grace", grace)
		return rp.killProcessGroup()
	}
}

// verifyProcessIdentity 通过 /proc/<pid>/exe 双重检查目标进程身份。
// 返回 (stopped, err)：
//   - stopped=true：进程已经退出（确实已停止，无需发信号）；
//   - err 非 nil：进程还在但无法确认是本插件（/proc 读不到、脚本路径不匹配、
//     exe 与目标不一致），调用方绝不能发信号，也不能宣称已停止；
//   - 两者皆零：身份确认，可以安全发送信号。
func (rp *RunningPlugin) verifyProcessIdentity() (bool, error) {
	// 插件进程已经退出：确实已停止。
	if rp.exited() {
		return true, nil
	}

	linkPath := fmt.Sprintf("%s/%d/exe", procRoot, rp.Pid)
	// kill前double check一下进程是否存在，以及进程是否是目标进程
	if !isFileExist(linkPath) {
		// 进程还在，却读不到 exe 链接：无法确认身份，不能宣称已停止。
		// 但进程可能刚好在这段窗口里退出（僵尸态），那确实已停止 —— 短暂等一下退出信号。
		if rp.exited() || rp.waitExitSignal(300*time.Millisecond) {
			return true, nil
		}
		return false, fmt.Errorf("cannot verify process identity for pid %d (%s is missing), refusing to report it as stopped", rp.Pid, linkPath)
	}
	realPath, err := os.Readlink(linkPath)
	if err != nil { // 读取失败，无法判断是否是目标进程
		rp.log.Error("Failed to readlink", "path", linkPath, logx.ErrKey, err)
		return false, fmt.Errorf("failed to readlink %s, error: %v", linkPath, err)
	}
	want := rp.targetRealPath()
	switch {
	case realPath == want:
		return false, nil
	case scriptInterpreters[filepath.Base(realPath)]: // 当目标插件是脚本时，进程的可执行文件是解释器，需要进一步判断是否是目标进程
		scriptPath, err := rp.readScriptPath()
		if err != nil {
			// fd 消失有两种时序竞态，都不该当成「身份不明」：
			//  a) 进程刚好在这段窗口里退出（脚本 fd 随进程消失）→ 按已停止处理；
			//  b) 解释器刚 exec 完、尚未打开脚本 fd（启动竞态）→ 短暂重试一次。
			if rp.exited() || rp.waitExitSignal(300*time.Millisecond) {
				return true, nil
			}
			time.Sleep(100 * time.Millisecond)
			if scriptPath, retryErr := rp.readScriptPath(); retryErr == nil {
				err = nil
				if scriptPath == rp.GetAbsPath() {
					return false, nil
				}
				return false, fmt.Errorf("cannot verify process identity for pid %d (script path %s does not match %s), refusing to report it as stopped", rp.Pid, scriptPath, rp.GetAbsPath())
			}
			// 重试后仍读不到且进程还活着：维持 #24 的保守语义。
			return false, fmt.Errorf("failed to readlink script fd of pid %d, error: %v", rp.Pid, err)
		}
		rp.log.Debug("Plugin real path and script path", "plugin", rp.Plugin.Name, "abs_path", rp.GetAbsPath(), "script_path", scriptPath)
		if scriptPath != rp.GetAbsPath() { // 脚本路径对不上：既不能误杀，也不能宣称已停止
			return false, fmt.Errorf("cannot verify process identity for pid %d (script path %s does not match %s), refusing to report it as stopped", rp.Pid, scriptPath, rp.GetAbsPath())
		}
		return false, nil
	default: // 进程路径不匹配：认定为其他进程，不进行kill；但也不能宣称已停止
		rp.log.Debug("Plugin is not the target process", "plugin", rp.Plugin.Name, "real_path", realPath)
		return false, fmt.Errorf("cannot verify process identity for pid %d (exe %s does not match %s), refusing to report it as stopped", rp.Pid, realPath, want)
	}
}

// targetRealPath 返回插件可执行文件解析符号链接后的真实路径。
// /proc/<pid>/exe 指向的是解析过符号链接的目标，若插件路径本身是软链
// （例如 /usr/local/bin/foo -> /opt/foo/bin/foo），直接比较会误判成「不是目标进程」。
// 解析失败时退回未解析的绝对路径。
func (rp *RunningPlugin) targetRealPath() string {
	abs := rp.GetAbsPath()
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return abs
	}
	return real
}

// exited 报告插件进程是否已经退出。
//
// 判据刻意不读 cmd.ProcessState：cmd.Wait() 正在后台回收协程里跑，读它会与
// 那个协程构成数据竞争（go test -race 会抓到）。这里只用两条无竞争的判据：
//   - doneCh 已有结果：后台回收协程已经拿到退出结果；
//   - kill(pid, 0) 返回 ESRCH：进程已经不在了。
func (rp *RunningPlugin) exited() bool {
	if rp.IsExited() {
		return true
	}
	return !rp.alive()
}

// waitExitSignal 短暂等待退出信号（doneCh）。
// 用于「进程刚好在这段窗口里退出（僵尸态）」的兜底：拿到信号说明确实已停止，
// 不该报「身份无法确认」。
func (rp *RunningPlugin) waitExitSignal(d time.Duration) bool {
	select {
	case <-rp.doneCh:
		return true
	case <-time.After(d):
		return false
	}
}

// alive 报告进程是否仍在运行：kill(pid, 0) 返回 nil 或 EPERM 都表示进程还在，
// ESRCH 表示已退出。
func (rp *RunningPlugin) alive() bool {
	if rp.Pid <= 0 {
		return false
	}
	err := syscall.Kill(rp.Pid, 0)
	if err == nil {
		return true
	}
	return errors.Is(err, syscall.EPERM)
}

// killProcessGroup 向插件进程组发送 SIGKILL 并等待退出结果。
// 等待超时只记录日志（进程已被 SIGKILL，语义上确实停掉了），
// 但仍会主动调用一次 Process.Kill 以保证 cmd.Wait 能返回、goroutine 不泄漏。
func (rp *RunningPlugin) killProcessGroup() error {
	err := syscall.Kill(-rp.Pid, syscall.SIGKILL)
	// kill失败，打印日志记录, 然后返回，通常kill会成功
	// 为了避免D进程无法kill最终引发反复堆积，这里不再进行kill
	if err != nil {
		rp.log.Error("Failed to kill plugin", "plugin", rp.Plugin.Name, logx.ErrKey, err)
		return fmt.Errorf("failed to kill plugin %s, error: %v", rp.Plugin.Name, err)
	}

	// 通过 RunPlugin 启动的 goroutine 已在等待 cmd.Wait()（结果写入
	// rp.doneCh）。此处复用该 doneCh，不再重复启动 goroutine 调用
	// Wait()——cmd.Wait 只能调用一次，重复调用是未定义行为。
	var waitErr error
	select {
	case <-time.After(3 * time.Second):
		waitErr = fmt.Errorf("failed to wait for plugin %s", rp.Plugin.Name)
		// 超过3秒后一直没有wait到，可能是进程D住了，为了避免goroutine泄漏，主动调用一次kill,确保wait返回
		if rp.Cmd != nil && rp.Cmd.Process != nil {
			rp.Cmd.Process.Kill()
		}
	case tmpErr := <-rp.doneCh:
		waitErr = tmpErr
	}
	if waitErr != nil { // 被kill的话这里也会收到error, debug的时候记录即可
		rp.log.Debug("Failed to wait for plugin", "plugin", rp.Plugin.Name, logx.ErrKey, waitErr)
	}
	return nil
}

// IsTimeout 返回插件进程是否超过了配置的超时时间。
// Plugin.Timeout < 0 被视为常驻进程，永远不超时；
// 其余情况下按 "启动时间 + Timeout秒" 判定。
func (rp *RunningPlugin) IsTimeout() bool {
	// 小于0认为是常驻进程，永不超时
	if rp.Plugin.Timeout < 0 {
		return false
	}

	return time.Since(rp.StartTime) > time.Duration(rp.Plugin.Timeout)*time.Second
}

// readScriptPath 返回插件进程的解释器所持有的脚本文件路径。
// 依次尝试 scriptFDs 中记录的描述符，取第一个存在的；都不存在时返回最后一次的错误。
func (rp *RunningPlugin) readScriptPath() (string, error) {
	var lastErr error
	for _, fd := range scriptFDs {
		path, err := os.Readlink(fmt.Sprintf("%s/%d/fd/%s", procRoot, rp.Pid, fd))
		if err == nil {
			return path, nil
		}
		lastErr = err
	}
	return "", lastErr
}

// GetAbsPath 返回插件可执行文件的绝对路径，结果会被缓存在 rp.AbsPath 中。
// 获取绝对路径失败时退回原始的 Plugin.ExecPath。
func (rp *RunningPlugin) GetAbsPath() string {
	if len(rp.AbsPath) > 0 {
		return rp.AbsPath
	}
	absPath, err := filepath.Abs(rp.Plugin.ExecPath)
	if err != nil {
		return rp.Plugin.ExecPath
	}
	rp.AbsPath = absPath
	return absPath
}

// IsExited 以非阻塞方式检查插件进程是否已退出。
// 如果 RunPlugin 启动的后台 goroutine 已将退出信息写入 doneCh，则返回 true。
func (rp *RunningPlugin) IsExited() bool {
	select {
	case <-rp.doneCh:
		return true
	default:
		return false
	}
}
