package collector

import (
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/logger"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/container"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/cpu"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/disk"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/memory"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/net"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// Manager 是采集任务的统一调度入口，持有按配置启用的所有 ITask。
type Manager struct {
	Tasks []task.ITask
	cfg   *config.AppConfig
}

// NewManager 根据 cfg 中各模块的 Interval 字段启用对应的采集任务，
// 任意 Interval <= 0 的模块都会被跳过。
func NewManager(cfg *config.AppConfig) *Manager {
	tasks := make([]task.ITask, 0)

	// CPU
	if cfg.Cpu.LoadAvg.Interval > 0 {
		tasks = append(tasks, cpu.NewLoadAvgTask(cfg))
	}
	if cfg.Cpu.Usage.Interval > 0 {
		tasks = append(tasks, cpu.NewUsageTask(cfg))
	}

	// Memory
	if cfg.Mem.Usage.Interval > 0 {
		tasks = append(tasks, memory.NewMemInfoTask(cfg))
	}

	// Net
	if cfg.Net.Flow.Interval > 0 {
		tasks = append(tasks, net.NewFlowTask(cfg))
	}

	// Container（manage-agent#69：cgroup/netns 容器维度）
	if cfg.Container.Interval > 0 {
		tasks = append(tasks, container.NewMetricsTask(cfg))
	}

	// Disk
	if cfg.Disk.Usage.Interval > 0 {
		tasks = append(tasks, disk.NewDfTask(cfg))
	}
	if cfg.Disk.Util.Interval > 0 {
		tasks = append(tasks, disk.NewIoUtilTask(cfg))
	}

	return &Manager{
		cfg:   cfg,
		Tasks: tasks,
	}
}

// Collect 触发一次采集：依次询问每个任务是否到达执行时间，
// 对到时的任务调用 DoCollect 收集 metrics 并合并返回。
// 即使某个任务返回错误，也不会影响其他任务的采集。
func (m *Manager) Collect() []*agent.Metric {
	now := time.Now()
	var data []*agent.Metric
	for _, t := range m.Tasks {
		if t.IsTrigger(now) {
			logger.Debug("Collect data, name: %s", t.GetName())
			metrics, err := t.DoCollect(now)
			if err == nil {
				data = append(data, metrics...)
			} else {
				logger.Debug("Failed to collect data, name: %s, err: %v", t.GetName(), err)
			}
			// 如果本次是task采集时间，则需要触发一次最终执行时间的更新
			t.UpdateLastRunTime(now)
		}
	}
	return data
}
