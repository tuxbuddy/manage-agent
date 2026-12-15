package collector

import (
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/logger"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/io"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/kernel"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/net"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// 采集器级自观测指标名（manage-agent#75，kernel-monitor 侧同口径）：
// 集中定义，字典对账与单测引用同一来源，避免名字漂移。
const (
	// MetricCollectorDuration 单次采集耗时（秒），tags: collector。
	MetricCollectorDuration = "kernel_monitor.collector.duration_seconds"
	// MetricCollectorSuccess 最近一次采集是否成功（1/0），tags: collector。
	MetricCollectorSuccess = "kernel_monitor.collector.success"
	// MetricCollectorError 最近一次失败的错误信息（文本值指标，
	// 出现即代表失败；不进标签，避免错误串打爆基数），tags: collector。
	MetricCollectorError = "kernel_monitor.collector.error"
)

// Manager 是 kernel-monitor 采集任务的统一调度入口。
type Manager struct {
	Tasks []task.ITask
	cfg   *config.AppConfig
}

// NewManager 按配置 interval 启用各采集任务（interval <= 0 跳过）。
func NewManager(cfg *config.AppConfig) *Manager {
	tasks := make([]task.ITask, 0)

	// 内核内存压力面（#70）
	if cfg.Kernel.Vmstat.Interval > 0 {
		tasks = append(tasks, kernel.NewVmstatTask(cfg))
	}
	if cfg.Kernel.Buddyinfo.Interval > 0 {
		tasks = append(tasks, kernel.NewBuddyinfoTask(cfg))
	}
	if cfg.Kernel.MemoryEvents.Interval > 0 {
		tasks = append(tasks, kernel.NewMemoryEventsTask(cfg))
	}

	// 内核网络压力面（#70）
	if cfg.Net.Sockstat.Interval > 0 {
		tasks = append(tasks, net.NewSockstatTask(cfg))
	}
	if cfg.Net.Netstat.Interval > 0 {
		tasks = append(tasks, net.NewNetstatTask(cfg))
	}
	if cfg.Net.TcpMemory.Interval > 0 {
		tasks = append(tasks, net.NewTcpMemoryTask(cfg))
	}

	// 网络设备深度补面（#85）：四个 collector 各自独立 enabled 开关默认关，
	// enabled 且 interval>0 才注册（未开启零读文件零序列）。
	if cfg.Net.Conntrack.Enabled && cfg.Net.Conntrack.Interval > 0 {
		tasks = append(tasks, net.NewConntrackTask(cfg))
	}
	if cfg.Net.Qdisc.Enabled && cfg.Net.Qdisc.Interval > 0 {
		tasks = append(tasks, net.NewQdiscTask(cfg))
	}
	if cfg.Net.HwDrop.Enabled && cfg.Net.HwDrop.Interval > 0 {
		tasks = append(tasks, net.NewHwDropTask(cfg))
	}
	if cfg.Net.RdmaLink.Enabled && cfg.Net.RdmaLink.Interval > 0 {
		tasks = append(tasks, net.NewRdmaLinkTask(cfg))
	}

	// 网卡链路层健康（#92）：sysfs 链路协商与 bond 拓扑，默认关——
	// enabled 且 interval>0 才注册（未开启零读 sysfs 零序列）。
	if cfg.Net.NetDevLink.Enabled && cfg.Net.NetDevLink.Interval > 0 {
		tasks = append(tasks, net.NewNetDevLinkTask(cfg))
	}

	// cgroup io 控制面（#72）
	if cfg.IO.Interval > 0 {
		tasks = append(tasks, io.NewIOTask(cfg))
	}

	// PSI 压力失速面（#79）：独立开关默认关——enabled 且 interval>0 才注册，
	// 序列基数增量（+15/节点）由运维按节点角色决策（config.Pressure 注释）。
	if cfg.Pressure.Enabled && cfg.Pressure.Interval > 0 {
		tasks = append(tasks, kernel.NewPressureTask(cfg))
	}

	// 时间同步状态（#87）：adjtimex(2)，7 条宿主级序列，默认关。
	if cfg.Timex.Enabled && cfg.Timex.Interval > 0 {
		tasks = append(tasks, kernel.NewTimexTask(cfg))
	}

	// CPU 调频状态（#91）：sysfs cpufreq，CPU 数 × 2~3 条序列，默认关。
	if cfg.Cpufreq.Enabled && cfg.Cpufreq.Interval > 0 {
		tasks = append(tasks, kernel.NewCpufreqTask(cfg))
	}

	// 宿主基础计数（#93）：FD/熵池/taint/进程计数/pid 上限，9 条常量序列，默认关。
	if cfg.HostBasics.Enabled && cfg.HostBasics.Interval > 0 {
		tasks = append(tasks, kernel.NewHostBasicsTask(cfg))
	}

	// NUMA 内存面（#94）：node meminfo + zoneinfo 水位，默认关。
	if cfg.Numa.Enabled && cfg.Numa.Interval > 0 {
		tasks = append(tasks, kernel.NewNumaTask(cfg))
	}

	// 网络软中断面（#90）：softnet_stat 六列 + softirqs 向量计数，默认关。
	if cfg.Softnet.Enabled && cfg.Softnet.Interval > 0 {
		tasks = append(tasks, net.NewSoftnetTask(cfg))
	}

	// 任务延时核算（#86）：taskstats netlink 窗口差分，宿主+容器行，默认关。
	if cfg.Delayacct.Enabled && cfg.Delayacct.Interval > 0 {
		tasks = append(tasks, kernel.NewDelayacctTask(cfg))
	}

	return &Manager{cfg: cfg, Tasks: tasks}
}

// Collect 触发一次采集：对到时任务计时采集并合并返回。
// 某个任务失败不影响其他任务；逐任务输出 duration/success/error 自观测
// （#75：采集器坏了要先在指标面暴露，而不是只看到「没数据」）。
// 数据源缺失（如 cgroup v1 无 memory.events/io 控制器）按 unsupported
// 计入 success=0 + error 文本——显式降级，不伪造 0。
func (m *Manager) Collect() []*agent.Metric {
	now := time.Now()
	tsNs := uint64(now.UnixNano())
	var data []*agent.Metric
	for _, t := range m.Tasks {
		if t.IsTrigger(now) {
			logger.Debug("Collect data, name: %s", t.GetName())
			start := time.Now()
			metrics, err := t.DoCollect(now)
			duration := time.Since(start).Seconds()
			if err == nil {
				data = append(data, metrics...)
			} else {
				logger.Debug("Failed to collect data, name: %s, err: %v", t.GetName(), err)
			}
			data = append(data, collectorSelfSamples(t.GetName(), duration, err, tsNs)...)
			t.UpdateLastRunTime(now)
		}
	}
	return data
}

// collectorSelfSamples 构造单个采集器的自观测三件套（#75）。
func collectorSelfSamples(collector string, durationSec float64, err error, tsNs uint64) []*agent.Metric {
	tags := map[string]string{"collector": collector}
	success := 1.0
	samples := []*agent.Metric{
		{Name: MetricCollectorDuration, NumValue: &durationSec, TsNs: tsNs, Tags: tags},
	}
	if err != nil {
		success = 0
		msg := err.Error()
		samples = append(samples, &agent.Metric{
			Name: MetricCollectorError, StrValue: &msg, TsNs: tsNs, Tags: tags,
		})
	}
	s := success
	samples = append(samples, &agent.Metric{
		Name: MetricCollectorSuccess, NumValue: &s, TsNs: tsNs, Tags: tags,
	})
	return samples
}
