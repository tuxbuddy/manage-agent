package collector

import (
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/logger"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/container"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/cpu"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/disk"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/memory"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/net"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
)

// Manager 是采集任务的统一调度入口，持有按配置启用的所有 ITask。
type Manager struct {
	Tasks []task.ITask
	cfg   *config.AppConfig
	// filters 按采集任务名缓存 include/exclude 过滤器（manage-agent#76）：
	// 未配置的任务拿到 nil 过滤器（全放行），编译失败 fail-open 并打日志。
	filters *matcher.SpecCache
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
		filters: matcher.NewSpecCache(cfg.Filters, func(name string, err error) {
			logger.Error("Invalid filter config for collector %s: %v (collector runs unfiltered)", name, err)
		}),
	}
}

// Collect 触发一次采集：依次询问每个任务是否到达执行时间，
// 对到时的任务调用 DoCollect 收集 metrics 并合并返回。
// 即使某个任务返回错误，也不会影响其他任务的采集。
//
// 字段过滤（manage-agent#76）：任务产出的指标名先过该任务配置的
// include/exclude 过滤器再入列——被裁掉的样本不推送，基数由配置收口。
func (m *Manager) Collect() []*agent.Metric {
	now := time.Now()
	var data []*agent.Metric
	for _, t := range m.Tasks {
		if t.IsTrigger(now) {
			logger.Debug("Collect data, name: %s", t.GetName())
			metrics, err := t.DoCollect(now)
			if err == nil {
				data = append(data, m.applyFilter(t.GetName(), metrics)...)
			} else {
				logger.Debug("Failed to collect data, name: %s, err: %v", t.GetName(), err)
			}
			// 如果本次是task采集时间，则需要触发一次最终执行时间的更新
			t.UpdateLastRunTime(now)
		}
	}
	return data
}

// applyFilter 按 collector 名对应的过滤器裁剪指标名；被裁剪的数量打 debug 日志。
func (m *Manager) applyFilter(collector string, metrics []*agent.Metric) []*agent.Metric {
	f := m.filters.For(collector)
	if f == nil {
		return metrics
	}
	kept := metrics[:0:0]
	dropped := 0
	for _, met := range metrics {
		if f.Allow(met.Name) {
			kept = append(kept, met)
		} else {
			dropped++
		}
	}
	if dropped > 0 {
		logger.Debug("Filter dropped %d metrics for collector %s", dropped, collector)
	}
	return kept
}
