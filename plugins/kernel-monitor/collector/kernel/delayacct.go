package kernel

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/attrib"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/utils"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// delayResources 是 8 资源枚举（有界；字典行同批维护）：对齐内核
// taskstats 的 *_delay_total 字段（纳秒）。
var delayResources = []struct {
	name string
	get  func(a TaskDelayAccum) uint64
}{
	{"cpu", func(a TaskDelayAccum) uint64 { return a.CPU }},
	{"blkio", func(a TaskDelayAccum) uint64 { return a.Blkio }},
	{"swapin", func(a TaskDelayAccum) uint64 { return a.Swapin }},
	{"freepages", func(a TaskDelayAccum) uint64 { return a.Freepages }},
	{"thrashing", func(a TaskDelayAccum) uint64 { return a.Thrashing }},
	{"compact", func(a TaskDelayAccum) uint64 { return a.Compact }},
	{"wpcopy", func(a TaskDelayAccum) uint64 { return a.Wpcopy }},
	{"irq", func(a TaskDelayAccum) uint64 { return a.IRQ }},
}

// DelayacctTask 是任务延时核算采集任务（manage-agent#86）：taskstats
// generic netlink 逐任务累计 → 窗口差分 → 宿主聚合 + 容器归属（#69 引擎）。
//
// 开关：delayacct.enabled 默认 false（未开启不注册任务、不建 netlink socket、
// 不遍历任务，零开销零序列）；开启后序列增量 = (1+容器数) × 8 资源（有界）。
//
// 口径：
//   - 内核字段是**累计纳秒**，本 collector 每窗口输出**窗口差分**（本窗口
//     新增等待秒数，ns→s 换算），非单调累计——rate() 不适用，直接看值；
//   - 基线首轮仅建立快照、无产出；新任务同样先建基线（首窗口 0，其历史
//     等待发生在观测窗口之前）；
//   - 任务退出窗口的尾差由内核 exit 推送携带，周期采集器不驻留监听，
//     尾差丢失是已知限制（README 写明）；
//   - pid 复用（cur < prev）差分按 0 处理，不产出负数；
//   - 前提探测 /proc/sys/kernel/task_delayacct：缺失/≠1 → 结构化
//     unsupported + 开启指引（运行时开启只对之后启动的任务生效）；
//   - 不做 per-pid series（高基数）——进程明细留给按需诊断（D2-A）。
type DelayacctTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// Fetch 拉取当前全部任务的 taskstats 累计快照（测试可覆写；默认平台
	// 实现：/proc 枚举 tgid + taskstats netlink）。
	Fetch func(maxTasks int) ([]TaskDelaySample, error)
	// ProcDelayacctPath 内核开关探测路径（测试可覆写）。
	ProcDelayacctPath string
	// ProcRoot /proc 根（默认平台实现枚举 tgid 用；测试可覆写）。
	ProcRoot string
	// ContainerBase cgroup 挂载根（容器归属；测试可覆写；默认 /sys/fs/cgroup）。
	ContainerBase string
	// prev 上轮累计快照（pid → 累计 ns）：窗口差分基线；nil 表示尚未建立。
	prev map[uint32]TaskDelayAccum
}

// NewDelayacctTask 创建 delayacct 采集任务（调用方保证 enabled+interval）。
func NewDelayacctTask(cfg *config.AppConfig) *DelayacctTask {
	t := &DelayacctTask{
		BaseTask: task.BaseTask{
			Name:     "delayacct",
			Interval: cfg.Delayacct.Interval,
		},
		cfg:               cfg,
		ProcDelayacctPath: "/proc/sys/kernel/task_delayacct",
		ProcRoot:          "/proc",
		ContainerBase:     "/sys/fs/cgroup",
	}
	t.Fetch = func(maxTasks int) ([]TaskDelaySample, error) {
		return fetchDelayacctSamples(t.ProcRoot, maxTasks)
	}
	return t
}

// maxTasks 单轮查询任务数上限（cfg 缺省回落包内默认；防 /proc 爆炸的有界
// 遍历预算）。
func (t *DelayacctTask) maxTasks() int {
	if t.cfg != nil && t.cfg.Delayacct.MaxTasks > 0 {
		return t.cfg.Delayacct.MaxTasks
	}
	return config.DefaultDelayacctMaxTasks
}

// DoCollect 探测内核开关 → 拉取快照 → 差分聚合 → 产出指标。
func (t *DelayacctTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	// 能力探测：task_delayacct 缺失（内核未编译 CONFIG_TASK_DELAY_ACCT 或
	// sysctl 不存在）/ ≠1（未启用）→ unsupported + 开启指引。
	if raw, err := utils.ReadFile(t.ProcDelayacctPath); err != nil {
		return nil, fmt.Errorf("delayacct unsupported: %s unreadable: %w；开启指引：内核需编译 "+
			"CONFIG_TASKSTATS/CONFIG_TASK_DELAY_ACCT，且 sysctl kernel.task_delayacct=1（或内核参数 delayacct；"+
			"运行时开启只对之后启动的任务生效）", t.ProcDelayacctPath, err)
	} else if v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64); err != nil {
		return nil, fmt.Errorf("delayacct unsupported: %s malformed: %w", t.ProcDelayacctPath, err)
	} else if v != 1 {
		return nil, fmt.Errorf("delayacct unsupported: kernel.task_delayacct=%d；开启指引：sysctl -w "+
			"kernel.task_delayacct=1（或内核参数 delayacct；运行时开启只对之后启动的任务生效）", v)
	}

	if t.Fetch == nil {
		return nil, fmt.Errorf("delayacct unsupported: no fetch implementation")
	}
	samples, err := t.Fetch(t.maxTasks())
	if err != nil {
		return nil, fmt.Errorf("delayacct unsupported: fetch taskstats: %w", err)
	}

	// pid → 容器（#69 归属引擎；开关默认关 → Scan 返回 nil，零读文件）。
	containerOf, containerTags := t.scanContainers()

	cur := make(map[uint32]TaskDelayAccum, len(samples))
	for _, s := range samples {
		cur[s.Pid] = s.Accum
	}
	if t.prev == nil {
		// 基线首轮：仅建立快照，无产出（未观测窗口的累计不计入窗口差分）。
		t.prev = cur
		return nil, nil
	}

	// 窗口差分 + 聚合：宿主行 = 全任务增量之和；容器行 = 该容器任务增量之和。
	// 上轮缺席的任务（新任务）本窗口增量记 0（先建基线，其历史累计发生在
	// 观测窗口之前）。
	var host TaskDelayAccum
	cSums := make([]TaskDelayAccum, len(containerTags))
	cActive := make([]bool, len(containerTags))
	for pid, acc := range cur {
		delta := TaskDelayAccum{}
		if old, ok := t.prev[pid]; ok {
			delta = acc.sub(old)
		}
		host = host.add(delta)
		if ci, ok := containerOf[pid]; ok {
			cSums[ci] = cSums[ci].add(delta)
			cActive[ci] = true
		}
	}
	// 快照轮替：只保留当前任务（退出任务的尾差随内核 exit 推送丢失——周期
	// 采集器的已知限制）。
	t.prev = cur

	tsNs := uint64(ts.UnixNano())
	var out []*agent.Metric
	for _, res := range delayResources {
		v := float64(res.get(host)) / 1e9 // ns → s
		out = append(out, &agent.Metric{
			Name:     "kernel_monitor.delayacct." + res.name + "_delay_seconds_total",
			NumValue: &v, TsNs: tsNs,
		})
	}
	for ci, tags := range containerTags {
		if !cActive[ci] {
			continue // 本轮无该容器任务样本：容器行缺席（不伪造 0）
		}
		for _, res := range delayResources {
			v := float64(res.get(cSums[ci])) / 1e9 // ns → s
			out = append(out, &agent.Metric{
				Name:     "kernel_monitor.container.delayacct." + res.name + "_delay_seconds_total",
				NumValue: &v, TsNs: tsNs, Tags: tags,
			})
		}
	}
	return out, nil
}

// scanContainers 扫描容器 cgroup 并构建 pid → 容器序号映射（及容器标签表，
// attrib.Scan 已按 rel 稳定排序）。container_attribution 未开启 → 空
// （宿主行照常）。
func (t *DelayacctTask) scanContainers() (map[uint32]int, []map[string]string) {
	containerOf := map[uint32]int{}
	var tags []map[string]string
	for _, e := range attrib.Scan(t.cfg, t.ContainerBase) {
		dir := attrib.Dir(e)
		if dir == "" {
			continue
		}
		raw, err := utils.ReadFile(dir + "/cgroup.procs")
		if err != nil {
			continue // 该容器进程列表不可读：容器行缺席
		}
		idx := len(tags)
		tagged := false
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			pid, err := strconv.ParseUint(line, 10, 32)
			if err != nil {
				continue
			}
			if _, dup := containerOf[uint32(pid)]; !dup {
				containerOf[uint32(pid)] = idx
				tagged = true
			}
		}
		if tagged {
			tags = append(tags, attrib.Tags(e.Attr))
		}
	}
	return containerOf, tags
}

// sub 窗口差分：pid 复用（cur < prev）钳为 0，不产出负数。
func (a TaskDelayAccum) sub(prev TaskDelayAccum) TaskDelayAccum {
	clamp := func(cur, old uint64) uint64 {
		if cur < old {
			return 0
		}
		return cur - old
	}
	return TaskDelayAccum{
		CPU:       clamp(a.CPU, prev.CPU),
		Blkio:     clamp(a.Blkio, prev.Blkio),
		Swapin:    clamp(a.Swapin, prev.Swapin),
		Freepages: clamp(a.Freepages, prev.Freepages),
		Thrashing: clamp(a.Thrashing, prev.Thrashing),
		Compact:   clamp(a.Compact, prev.Compact),
		Wpcopy:    clamp(a.Wpcopy, prev.Wpcopy),
		IRQ:       clamp(a.IRQ, prev.IRQ),
	}
}

// add 聚合累加。
func (a TaskDelayAccum) add(b TaskDelayAccum) TaskDelayAccum {
	return TaskDelayAccum{
		CPU:       a.CPU + b.CPU,
		Blkio:     a.Blkio + b.Blkio,
		Swapin:    a.Swapin + b.Swapin,
		Freepages: a.Freepages + b.Freepages,
		Thrashing: a.Thrashing + b.Thrashing,
		Compact:   a.Compact + b.Compact,
		Wpcopy:    a.Wpcopy + b.Wpcopy,
		IRQ:       a.IRQ + b.IRQ,
	}
}
