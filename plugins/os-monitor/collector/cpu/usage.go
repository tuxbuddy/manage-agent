package cpu

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/utils"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// UsageTask CPU使用率采集任务
type UsageTask struct {
	task.BaseTask
	cfg       *config.AppConfig
	lastStats *CpuStats
}

// CpuStats CPU统计信息
type CpuStats struct {
	User      uint64
	Nice      uint64
	System    uint64
	Idle      uint64
	IOWait    uint64
	IRQ       uint64
	SoftIRQ   uint64
	Steal     uint64
	Guest     uint64
	GuestNice uint64
}

// NewUsageTask 创建CPU使用率采集任务
func NewUsageTask(cfg *config.AppConfig) *UsageTask {
	return &UsageTask{
		BaseTask: task.BaseTask{
			Name:        "cpu_usage",
			Interval:    cfg.Cpu.Usage.Interval,
			LastRunTime: time.Time{},
		},
		cfg: cfg,
	}
}

// DoCollect 收集CPU使用率数据
func (u *UsageTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	currentStats, err := u.getCpuStats()
	if err != nil {
		return nil, err
	}
	defer func() {
		u.lastStats = currentStats
	}()

	if u.lastStats == nil {
		// 第一次运行只建基线、不产出样本：不算采集失败
		//（#75 自观测口径：success=1、零样本，避免每次重启都误报失败）
		return nil, nil
	}

	// 计算时间差
	if !ts.After(u.LastRunTime) {
		return nil, fmt.Errorf("invalid time duration")
	}

	return UsageMetrics(u.lastStats, currentStats, uint64(ts.UnixNano()))
}

// safeDiff 计算两个 uint64 计数器的差值，处理计数器回绕/重置（current < last）的情况，
// 避免无符号减法下溢产生巨大错误值。
func safeDiff(cur, last uint64) uint64 {
	if cur < last {
		return 0
	}
	return cur - last
}

// UsageMetrics 基于两次 /proc/stat 采样计算 CPU 使用率指标。
// 抽成纯函数：便于字典对账（manage-agent#76 采集面指标字典）与夹具化单测，
// 不依赖 /proc 读取。prev 为 nil 时返回错误（基线由 DoCollect 维护）。
func UsageMetrics(prev, current *CpuStats, tsNs uint64) ([]*agent.Metric, error) {
	if prev == nil || current == nil {
		return nil, fmt.Errorf("missing cpu stats baseline")
	}

	// 计算总CPU时间差（基于 safeDiff 求和，避免 uint64 下溢）
	totalDiff := safeDiff(current.User, prev.User) +
		safeDiff(current.Nice, prev.Nice) +
		safeDiff(current.System, prev.System) +
		safeDiff(current.Idle, prev.Idle) +
		safeDiff(current.IOWait, prev.IOWait) +
		safeDiff(current.IRQ, prev.IRQ) +
		safeDiff(current.SoftIRQ, prev.SoftIRQ) +
		safeDiff(current.Steal, prev.Steal) +
		safeDiff(current.Guest, prev.Guest) +
		safeDiff(current.GuestNice, prev.GuestNice)

	if totalDiff == 0 {
		// 无有效差值（如计数器回绕后仍同值）：调用方保持基线更新，避免卡在旧数据
		return nil, fmt.Errorf("invalid cpu time difference")
	}

	// 计算各种使用率差值（使用 safeDiff 防止 uint64 下溢）
	userDiff := safeDiff(current.User, prev.User)
	niceDiff := safeDiff(current.Nice, prev.Nice)
	systemDiff := safeDiff(current.System, prev.System)
	idleDiff := safeDiff(current.Idle, prev.Idle)
	iowaitDiff := safeDiff(current.IOWait, prev.IOWait)
	irqDiff := safeDiff(current.IRQ, prev.IRQ)
	softirqDiff := safeDiff(current.SoftIRQ, prev.SoftIRQ)
	stealDiff := safeDiff(current.Steal, prev.Steal)
	guestDiff := safeDiff(current.Guest, prev.Guest)
	guestNiceDiff := safeDiff(current.GuestNice, prev.GuestNice)

	// 计算各种使用率百分比
	userUsage := float64(userDiff) / float64(totalDiff) * 100.0
	niceUsage := float64(niceDiff) / float64(totalDiff) * 100.0
	systemUsage := float64(systemDiff) / float64(totalDiff) * 100.0
	idleUsage := float64(idleDiff) / float64(totalDiff) * 100.0
	iowaitUsage := float64(iowaitDiff) / float64(totalDiff) * 100.0
	irqUsage := float64(irqDiff) / float64(totalDiff) * 100.0
	softirqUsage := float64(softirqDiff) / float64(totalDiff) * 100.0
	stealUsage := float64(stealDiff) / float64(totalDiff) * 100.0
	guestUsage := float64(guestDiff) / float64(totalDiff) * 100.0
	guestNiceUsage := float64(guestNiceDiff) / float64(totalDiff) * 100.0

	// 总体CPU使用率，约束到 [0, 100] 防止 idle+iowait > 100 时出现负值
	totalUsage := 100.0 - idleUsage - iowaitUsage
	if totalUsage < 0 {
		totalUsage = 0
	} else if totalUsage > 100 {
		totalUsage = 100
	}
	metrics := []*agent.Metric{
		{
			Name:     "cpu_usage",
			NumValue: &totalUsage,
			TsNs:     tsNs,
			Tags:     map[string]string{"cpu_id": "all"},
		},
		{Name: "user_usage", NumValue: &userUsage, TsNs: tsNs, Tags: map[string]string{"cpu_id": "all"}},
		{Name: "nice_usage", NumValue: &niceUsage, TsNs: tsNs, Tags: map[string]string{"cpu_id": "all"}},
		{Name: "system_usage", NumValue: &systemUsage, TsNs: tsNs, Tags: map[string]string{"cpu_id": "all"}},
		{Name: "idle_usage", NumValue: &idleUsage, TsNs: tsNs, Tags: map[string]string{"cpu_id": "all"}},
		{Name: "iowait_usage", NumValue: &iowaitUsage, TsNs: tsNs, Tags: map[string]string{"cpu_id": "all"}},
		{Name: "irq_usage", NumValue: &irqUsage, TsNs: tsNs, Tags: map[string]string{"cpu_id": "all"}},
		{Name: "softirq_usage", NumValue: &softirqUsage, TsNs: tsNs, Tags: map[string]string{"cpu_id": "all"}},
		{Name: "steal_usage", NumValue: &stealUsage, TsNs: tsNs, Tags: map[string]string{"cpu_id": "all"}},
		{Name: "guest_usage", NumValue: &guestUsage, TsNs: tsNs, Tags: map[string]string{"cpu_id": "all"}},
		{Name: "guest_nice_usage", NumValue: &guestNiceUsage, TsNs: tsNs, Tags: map[string]string{"cpu_id": "all"}},
	}

	return metrics, nil
}

// getCpuStats 从/proc/stat读取CPU统计信息
func (u *UsageTask) getCpuStats() (*CpuStats, error) {
	content, err := utils.ReadFile("/proc/stat")
	if err != nil {
		return nil, err
	}
	return ParseCpuStats(content)
}

// ParseCpuStats 从 /proc/stat 文本解析 aggregate CPU 行（"cpu  ..."）。
// 纯函数：便于夹具化单测与字典对账（不依赖 /proc 存在，darwin 也能跑）。
func ParseCpuStats(content string) (*CpuStats, error) {
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(line, "cpu ") {
			parts := strings.Fields(line)
			if len(parts) < 11 {
				continue
			}

			stats := &CpuStats{}
			stats.User, _ = strconv.ParseUint(parts[1], 10, 64)
			stats.Nice, _ = strconv.ParseUint(parts[2], 10, 64)
			stats.System, _ = strconv.ParseUint(parts[3], 10, 64)
			stats.Idle, _ = strconv.ParseUint(parts[4], 10, 64)
			stats.IOWait, _ = strconv.ParseUint(parts[5], 10, 64)
			stats.IRQ, _ = strconv.ParseUint(parts[6], 10, 64)
			stats.SoftIRQ, _ = strconv.ParseUint(parts[7], 10, 64)
			stats.Steal, _ = strconv.ParseUint(parts[8], 10, 64)
			stats.Guest, _ = strconv.ParseUint(parts[9], 10, 64)
			stats.GuestNice, _ = strconv.ParseUint(parts[10], 10, 64)

			return stats, nil
		}
	}

	return nil, fmt.Errorf("cpu stats not found")
}
