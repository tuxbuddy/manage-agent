package kernel

import (
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/utils"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// BuddyinfoTask 是 /proc/buddyinfo 采集任务（伙伴系统碎片化，#70）。
// 标签 node/zone/order 全为内核有界枚举（node 数个 × zone 常量 × order 0..10），
// 基数天然有界，无需字段过滤。
type BuddyinfoTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// procPath 测试可覆写为夹具文件。
	procPath string
}

// NewBuddyinfoTask 创建 /proc/buddyinfo 采集任务。
func NewBuddyinfoTask(cfg *config.AppConfig) *BuddyinfoTask {
	return &BuddyinfoTask{
		BaseTask: task.BaseTask{
			Name:     "buddyinfo",
			Interval: cfg.Kernel.Buddyinfo.Interval,
		},
		cfg:      cfg,
		procPath: "/proc/buddyinfo",
	}
}

// DoCollect 读取 /proc/buddyinfo 并产出指标。
func (t *BuddyinfoTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	content, err := utils.ReadFile(t.procPath)
	if err != nil {
		return nil, err
	}
	return ParseBuddyinfo(content, uint64(ts.UnixNano())), nil
}

// ParseBuddyinfo 解析 /proc/buddyinfo 文本为指标。
// 行形态：`node 0, zone DMA 1 0 1 0 ...`（11 个 order 的空闲块数）。
// 指标名：kernel_monitor.buddyinfo.blocks，tags: node/zone/order。
// 纯函数：夹具化单测与字典对账用；无有效行返回 nil（缺席即无数据，不伪造 0）。
func ParseBuddyinfo(content string, tsNs uint64) []*agent.Metric {
	var out []*agent.Metric
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		// 最小形态：node <n>, zone <name> + 至少 1 个 order 计数
		//（内核原文是 `Node 0, zone ...`，大小写不敏感匹配）
		if len(fields) < 5 || !strings.EqualFold(fields[0], "node") || !strings.EqualFold(fields[2], "zone") {
			continue
		}
		node := strings.TrimSuffix(fields[1], ",")
		zone := fields[3]
		counts := fields[4:]
		for order, tok := range counts {
			v, err := strconv.ParseUint(tok, 10, 64)
			if err != nil {
				continue
			}
			val := float64(v)
			out = append(out, &agent.Metric{
				Name:     "kernel_monitor.buddyinfo.blocks",
				NumValue: &val,
				TsNs:     tsNs,
				Tags: map[string]string{
					"node":  node,
					"zone":  zone,
					"order": strconv.Itoa(order),
				},
			})
		}
	}
	return out
}
