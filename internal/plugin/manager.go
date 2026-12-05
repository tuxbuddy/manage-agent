package plugin

import (
	"context"
	"fmt"
	"go.uber.org/zap"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/robfig/cron/v3"
	"github.com/yi-nology/manage-agent/internal/config"
	"gopkg.in/yaml.v3"
)

// RunningPlugin 表示一个正在运行中的插件实例，包含插件配置、
// 进程句柄、启动时间，以及用于接收进程退出信号的 doneCh。
type RunningPlugin struct {
	Plugin    *Plugin
	AbsPath   string
	Pid       int
	StartTime time.Time
	Cmd       *exec.Cmd

	doneCh chan error
	log    *zap.Logger
}

// Manager 是插件管理器，负责加载插件配置、按 cron 调度拉起插件进程、
// 并跟踪运行中的插件以便进行超时/退出回收。
type Manager struct {
	Plugins        map[string]*Plugin
	Cron           *cron.Cron
	Lock           sync.Mutex
	RunningPlugins map[string]*RunningPlugin

	innerCancel context.CancelFunc
	log         *zap.Logger
}

// NewPluginManager 扫描 config.PluginsConfDir 下的插件配置文件（yaml），
// 逐个反序列化并校验，成功且启用的插件会被加入 Plugins。
// 若插件配置中 run_on_boot 为 true，会在这里就拉起一次；
// 同名插件重复会返回错误。
func NewPluginManager(config *config.Config, log *zap.Logger) (*Manager, error) {
	pluginManager := &Manager{
		Plugins:        make(map[string]*Plugin),
		Cron:           cron.New(cron.WithParser(cron.NewParser(cron.Second | cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.DowOptional))),
		RunningPlugins: make(map[string]*RunningPlugin),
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
			log.Error("read plugin file failed", zap.String("plugin", plugin.Name), zap.Error(err))
			continue
		}
		err = yaml.Unmarshal(content, plugin)
		if err != nil {
			log.Error("plugin unmarshal failed", zap.String("plugin", plugin.Name), zap.Error(err))
			continue
		}

		if err := plugin.Validate(); err != nil {
			log.Error("validate plugin failed", zap.String("plugin", plugin.Name), zap.Error(err))
			continue
		}

		_, ok := pluginManager.Plugins[plugin.Name]
		if ok {
			return nil, fmt.Errorf("plugin %s already exists", plugin.Name)
		}

		if plugin.RunOnBoot {
			rp, err := pluginManager.RunPlugin(plugin)
			if err != nil {
				log.Error("Failed to run plugin on boot", zap.String("plugin", plugin.Name), zap.Error(err))
				continue
			}
			pluginManager.RunningPlugins[plugin.Name] = rp
		}

		if !plugin.Enable {
			log.Info("Plugin is not enabled, skipping", zap.String("plugin", plugin.Name))
			continue
		} else {
			log.Info("Loaded plugin", zap.String("plugin", plugin.Name), zap.String("cron", plugin.Cron), zap.Bool("enable", plugin.Enable), zap.Bool("run_on_boot", plugin.RunOnBoot))
		}
		pluginManager.Plugins[plugin.Name] = plugin
	}
	return pluginManager, nil
}

// Start 为所有启用的插件注册 cron 任务并启动调度器，
// 同时拉起插件监控 goroutine 定期回收超时/已退出的插件。
// 对于常驻进程（timeout < 0）如果已在运行则不重复拉起；
// 其他插件在本轮调度前会先尝试停止上一轮实例。
func (m *Manager) Start() {
	// 添加所有插件的cron任务
	for _, plugin := range m.Plugins {
		_, err := m.Cron.AddFunc(plugin.Cron, func() {
			// 跑起来之前先检查一次是否有插件运行
			m.Lock.Lock()
			defer m.Lock.Unlock()
			rp, ok := m.RunningPlugins[plugin.Name]
			if ok && rp.Plugin.Timeout < 0 { // 如果有正在执行的，且他的timeout小于0（常驻进程），则不进行启动
				m.log.Debug("Plugin is already running", zap.String("plugin", plugin.Name))
				return
			} else if ok {
				err := rp.Stop()
				if err != nil { // 停止失败，这次不再操作，留待下次继续尝试
					m.log.Error("Failed to stop plugin", zap.String("plugin", plugin.Name), zap.Error(err))
					return
				}
				delete(m.RunningPlugins, plugin.Name)
			}

			m.log.Info("Running plugin", zap.String("plugin", plugin.Name))
			rp, err := m.RunPlugin(plugin) // 拉起插件进程，如果进程内部处理完毕，则自动回收
			if err != nil {
				m.log.Error("Failed to run plugin", zap.String("plugin", plugin.Name), zap.Error(err))
				return
			}

			// 添加拉起的进程到runningPlugins中
			m.RunningPlugins[plugin.Name] = rp
		})
		if err != nil {
			m.log.Error("Failed to add plugin to cron", zap.String("plugin", plugin.Name), zap.Error(err))
			continue
		}
	}

	// 创建一个内部context, 用于收到信号时退出
	ctxt, cancel := context.WithCancel(context.Background())
	m.innerCancel = cancel
	m.Cron.Start()
	m.LaunchPluginMonitor(ctxt)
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

// Stop 停止 cron 调度、逐个停止运行中的插件，并取消插件监控循环。
func (m *Manager) Stop() {
	m.log.Info("Stopping plugin manager")
	// 关闭schedule
	m.Cron.Stop()

	// 退出所有正在执行的插件
	for _, rp := range m.RunningPlugins {
		rp.Stop()
	}

	m.innerCancel()
}

// RunPlugin 在独立进程组中拉起插件子进程（Setpgid=true，
// 以便后续使用负 PID kill能一次性清理整个进程组），
// 并启动一个 goroutine 等待进程退出、将 error 写入 doneCh 以供后续回收。
func (m *Manager) RunPlugin(plugin *Plugin) (*RunningPlugin, error) {
	cmd := exec.Command(plugin.ExecPath, plugin.Args)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	startTime := time.Now()
	err := cmd.Start()
	if err != nil {
		m.log.Error("Failed to start plugin", zap.String("plugin", plugin.Name), zap.Error(err))
		return nil, err
	}

	rp := &RunningPlugin{Plugin: plugin, Pid: cmd.Process.Pid, StartTime: startTime, Cmd: cmd,
		doneCh: make(chan error), log: m.log}

	// 启动一个goroutine，等待返回，将error写入doneCh，用于回收进程
	go func() {
		rp.doneCh <- rp.Cmd.Wait()
		close(rp.doneCh)
	}()
	return rp, nil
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
		if rp.IsExited() {
			delete(m.RunningPlugins, rp.Plugin.Name)
			continue
		}
		if rp.IsTimeout() || (rp.Cmd.ProcessState != nil && rp.Cmd.ProcessState.Exited()) {
			m.log.Info("plugin timeout, stopping",
				zap.String("plugin", rp.Plugin.Name),
				zap.Int("pid", rp.Pid),
				zap.Time("start_time", rp.StartTime))
			if err := rp.Stop(); err != nil {
				continue
			}
			delete(m.RunningPlugins, rp.Plugin.Name)
			m.log.Info("Successfully stopped plugin", zap.String("plugin", rp.Plugin.Name))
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

// Stop 尝试安全地停止插件进程组。
// 为防误杀，会先通过 /proc/<pid>/exe 符号链双重检查目标进程：
//   - 路径与插件 ExecPath 一致时，向负 PID 发送 SIGKILL；
//   - 如果是脚本解释器进程，则进一步检查解释器持有的脚本描述符是否指向目标脚本。
//
// 杀死后最多等待 3 秒 cmd.Wait 返回，超时会主动调用 Process.Kill 避免 goroutine 泄露。
// 所有错误路径会返回包含上下文的 error，进程已不存在时返回 nil。
func (rp *RunningPlugin) Stop() error {
	rp.log.Info("Stopping plugin", zap.String("plugin", rp.Plugin.Name))

	linkPath := fmt.Sprintf("/proc/%d/exe", rp.Pid)
	// kill前double check一下进程是否存在，以及进程是否是目标进程
	if isFileExist(linkPath) {
		realPath, err := os.Readlink(linkPath)
		if err != nil { // 读取失败，无法判断是否是目标进程，放行，等待下次检查
			rp.log.Error("Failed to readlink", zap.String("path", linkPath), zap.Error(err))
			return fmt.Errorf("failed to readlink %s, error: %v", linkPath, err)
		}
		if realPath == rp.GetAbsPath() {
			err := syscall.Kill(-rp.Pid, syscall.SIGKILL)
			// kill失败，打印日志记录, 然后返回，通常kill会成功
			// 为了避免D进程无法kill最终引发反复堆积，这里不再进行kill
			if err != nil {
				rp.log.Error("Failed to kill plugin", zap.String("plugin", rp.Plugin.Name), zap.Error(err))
				return fmt.Errorf("failed to kill plugin %s, error: %v", rp.Plugin.Name, err)
			}

			// 最多等待3秒，超过3秒的话认为回收异常, 拉起插件时已经有goroutine在等待了，这里不调用cmd.Wait回收
			select {
			case <-time.After(3 * time.Second):
				err = fmt.Errorf("failed to wait for plugin %s", rp.Plugin.Name)
				// 超过3秒后一直没有wait到，可能是进程D住了，为了避免goroutine泄漏，主动调用一次kill,确保wait返回
				rp.Cmd.Process.Kill()
			case tmpErr := <-rp.doneCh:
				err = tmpErr
			}
			if err != nil { // 被kill的话这里也会收到error, debug的时候记录即可
				rp.log.Debug("Failed to wait for plugin", zap.String("plugin", rp.Plugin.Name), zap.Error(err))
			}
		} else if scriptInterpreters[filepath.Base(realPath)] { // 当目标插件是脚本时，进程的可执行文件是解释器，需要进一步判断是否是目标进程
			scriptPath, err := rp.readScriptPath()
			if err != nil {
				return fmt.Errorf("failed to readlink script fd of pid %d, error: %v", rp.Pid, err)
			}
			rp.log.Debug("Plugin real path and script path", zap.String("plugin", rp.Plugin.Name), zap.String("abs_path", rp.GetAbsPath()), zap.String("script_path", scriptPath))
			if scriptPath == rp.GetAbsPath() { // 255指向的路径和脚本路径一致，则认为是目标进程，进行kill
				err := syscall.Kill(-rp.Pid, syscall.SIGKILL)
				// kill失败，打印日志记录, 然后返回，通常kill会成功
				// 为了避免D进程无法kill最终引发反复堆积，这里不再进行kill
				if err != nil {
					rp.log.Error("Failed to kill plugin", zap.String("plugin", rp.Plugin.Name), zap.Error(err))
					return fmt.Errorf("failed to kill plugin %s, error: %v", rp.Plugin.Name, err)
				}

				// 通过 RunPlugin 启动的 goroutine 已在等待 cmd.Wait()（结果写入
				// rp.doneCh）。此处复用该 doneCh，不再重复启动 goroutine 调用
				// Wait()——cmd.Wait 只能调用一次，重复调用是未定义行为。
				select {
				case <-time.After(3 * time.Second):
					err = fmt.Errorf("failed to wait for plugin %s", rp.Plugin.Name)
					// 超过3秒后一直没有wait到，可能是进程D住了，为了避免goroutine泄漏，主动调用一次kill,确保wait返回
					rp.Cmd.Process.Kill()
				case tmpErr := <-rp.doneCh:
					err = tmpErr
				}
				if err != nil { // 被kill的话这里也会收到error, debug的时候记录即可
					rp.log.Debug("Failed to wait for plugin", zap.String("plugin", rp.Plugin.Name), zap.Error(err))
				}
			}
		} else { // 进程路径不匹配，认定为其他进程，不进行kill, 直接清理掉
			rp.log.Debug("Plugin is not the target process", zap.String("plugin", rp.Plugin.Name), zap.String("real_path", realPath))
		}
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
		path, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", rp.Pid, fd))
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
