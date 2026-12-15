package net

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/utils"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// ConntrackTask 是 nf_conntrack 表占用/容量采集任务（manage-agent#85）：
// /proc/sys/net/netfilter/nf_conntrack_count 与 nf_conntrack_max。
//
// 开关：net.conntrack.enabled 默认 false（Manager 未开启不注册，零读文件
// 零序列）；sysctl 缺失（内核未编/未加载 nf_conntrack）→ 结构化 unsupported
// 错误进自观测，不伪造 0。
//
// 口径对齐华佗 net_conntrack：只导出占用与容量原值（entry_count /
// entry_max），饱和度交给 PromQL（entry_count / entry_max）。
type ConntrackTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// SysctlDir 测试可覆写为夹具目录（默认 /proc/sys/net/netfilter）。
	SysctlDir string
}

// NewConntrackTask 创建 conntrack 采集任务（调用方保证 enabled+interval）。
func NewConntrackTask(cfg *config.AppConfig) *ConntrackTask {
	return &ConntrackTask{
		BaseTask: task.BaseTask{
			Name:     "conntrack",
			Interval: cfg.Net.Conntrack.Interval,
		},
		cfg:       cfg,
		SysctlDir: "/proc/sys/net/netfilter",
	}
}

// DoCollect 读取 count/max 两个 sysctl 并产出指标。
func (t *ConntrackTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	countPath := filepath.Join(t.SysctlDir, "nf_conntrack_count")
	maxPath := filepath.Join(t.SysctlDir, "nf_conntrack_max")
	countRaw, err := utils.ReadFile(countPath)
	if err != nil {
		return nil, fmt.Errorf("conntrack unsupported: %s: %w", countPath, err)
	}
	maxRaw, err := utils.ReadFile(maxPath)
	if err != nil {
		return nil, fmt.Errorf("conntrack unsupported: %s: %w", maxPath, err)
	}
	count, err := parseUintTrim(countRaw)
	if err != nil {
		return nil, fmt.Errorf("conntrack invalid count: %w", err)
	}
	max, err := parseUintTrim(maxRaw)
	if err != nil {
		return nil, fmt.Errorf("conntrack invalid max: %w", err)
	}
	tsNs := uint64(ts.UnixNano())
	cv, mv := float64(count), float64(max)
	return []*agent.Metric{
		{Name: "kernel_monitor.conntrack.entry_count", NumValue: &cv, TsNs: tsNs},
		{Name: "kernel_monitor.conntrack.entry_max", NumValue: &mv, TsNs: tsNs},
	}, nil
}

// parseUintTrim 解析 sysctl 文件里的十进制整数（容忍首尾空白/换行）。
func parseUintTrim(text string) (uint64, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(text), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse uint %q: %w", strings.TrimSpace(text), err)
	}
	return v, nil
}
