package kernel

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/attrib"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/logger"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/utils"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
)

// DefaultMemoryEvents 是 cgroup memory.events 的默认白名单（#70 表内
// low/high/max/oom/oom_kill/oom_group_kill 全集；内核扩展字段如 watermark_*
// 需显式配置 included 才出）。
var DefaultMemoryEvents = []string{
	"low", "high", "max", "oom", "oom_kill", "oom_group_kill",
}

// MemoryEventsTask 是 cgroup memory.events 采集任务（#70）。
//
// 归属口径：宿主行恒读根 cgroup（host 级，无标签，向后兼容）；#82 起
// container_attribution.enabled=true 时按 #69 归属引擎增容器行
// （kernel_monitor.container.memory_events.<event>，带 6 标签子集；
// memory.events 仅 cgroup v2 存在，v1 容器行缺席不伪造）。
type MemoryEventsTask struct {
	task.BaseTask
	cfg    *config.AppConfig
	filter *matcher.Filter
	// EventsPath 测试可覆写为夹具文件。
	EventsPath string
	// ContainerBase 是 cgroup 挂载根（测试可覆写；默认 /sys/fs/cgroup）。
	ContainerBase string
}

// NewMemoryEventsTask 创建 memory.events 采集任务。
func NewMemoryEventsTask(cfg *config.AppConfig) *MemoryEventsTask {
	return &MemoryEventsTask{
		BaseTask: task.BaseTask{
			Name:     "memory_events",
			Interval: cfg.Kernel.MemoryEvents.Interval,
		},
		cfg:           cfg,
		filter:        cfg.BuildFilter("memory_events", DefaultMemoryEvents),
		EventsPath:    "/sys/fs/cgroup/memory.events",
		ContainerBase: "/sys/fs/cgroup",
	}
}

// DoCollect 读取根 cgroup 的 memory.events 并产出指标。
// 文件不存在（cgroup v1 / 未挂载）时返回 unsupported 错误——
// 调用方（Manager）会把它记进 success=0 + error 自观测，不伪造 0。
func (t *MemoryEventsTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	content, err := utils.ReadFile(t.EventsPath)
	if err != nil {
		return nil, fmt.Errorf("memory.events unsupported: %w", err)
	}
	tsNs := uint64(ts.UnixNano())
	out := t.ToMetrics(content, tsNs)
	// 容器行（#82）：开关默认关 → attrib.Scan 直接返回 nil（零读文件）。
	for _, e := range attrib.Scan(t.cfg, t.ContainerBase) {
		dir := attrib.V2Dir(e) // memory.events 仅 cgroup v2；v1 容器行缺席不伪造
		if dir == "" {
			continue
		}
		raw, err := utils.ReadFile(filepath.Join(dir, "memory.events"))
		if err != nil {
			continue
		}
		out = append(out, t.toContainerMetrics(raw, attrib.Tags(e.Attr), tsNs)...)
	}
	return out, nil
}

// toContainerMetrics 解析容器 cgroup 的 memory.events，指标名
// kernel_monitor.container.memory_events.<event>，带容器归属标签。
// 过滤键与宿主行同为事件名（low/high/max/...）。
func (t *MemoryEventsTask) toContainerMetrics(content string, tags map[string]string, tsNs uint64) []*agent.Metric {
	var out []*agent.Metric
	for _, line := range strings.Split(content, "\n") {
		parts := strings.Fields(line)
		if len(parts) != 2 {
			continue
		}
		event := parts[0]
		v, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			continue
		}
		if !t.filter.Allow(event) {
			continue
		}
		val := float64(v)
		out = append(out, &agent.Metric{
			Name:     "kernel_monitor.container.memory_events." + event,
			NumValue: &val,
			TsNs:     tsNs,
			Tags:     tags,
		})
	}
	return out
}

// toMetrics 解析 memory.events 文本（`<event> <count>` 行）并按过滤器裁剪。
// 指标名：kernel_monitor.memory_events.<event>；host 级、无标签。
func (t *MemoryEventsTask) ToMetrics(content string, tsNs uint64) []*agent.Metric {
	var out []*agent.Metric
	for _, line := range strings.Split(content, "\n") {
		parts := strings.Fields(line)
		if len(parts) != 2 {
			continue
		}
		event := parts[0]
		v, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			continue
		}
		if !t.filter.Allow(event) {
			continue
		}
		val := float64(v)
		out = append(out, &agent.Metric{
			Name:     "kernel_monitor.memory_events." + event,
			NumValue: &val,
			TsNs:     tsNs,
		})
	}
	if len(out) == 0 {
		logger.Debug("memory.events: no whitelisted events parsed")
	}
	return out
}
