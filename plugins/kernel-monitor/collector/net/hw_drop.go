package net

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// MetricHwRxDroppedTotal 是网卡接收方向硬件丢包累计数的指标名（#85）。
const MetricHwRxDroppedTotal = "kernel_monitor.netdev_hw.rx_dropped_total"

// HwDropTask 是网卡硬件丢包采集任务（manage-agent#85）。
//
// 口径（对齐华佗 netdev_hw，按本插件纯 sysfs 边界裁剪）：
//   - 优先读 sysfs `statistics/rx_missed_errors`（驱动上报的硬件 FIFO 丢包）；
//     文件缺失或为 0 时回退 `statistics/rx_dropped`（近似口径：无 eBPF
//     软件丢包计数可减，help 已写明可能高估，绝不伪造缺失设备）；
//   - 仅采集带 `device/driver` 的真实网卡（跳过 lo 与无驱动的虚拟接口），
//     标签 device + driver（有界）；驱动解析失败该设备跳过；
//   - 全部设备缺失/不可读 → 结构化 unsupported 错误进自观测。
//
// 开关：net.hw_drop.enabled 默认 false（未开启不注册任务、零读文件零序列）。
type HwDropTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// SysClassNet 测试可覆写为夹具目录（默认 /sys/class/net）。
	SysClassNet string
}

// NewHwDropTask 创建网卡硬件丢包采集任务（调用方保证 enabled+interval）。
func NewHwDropTask(cfg *config.AppConfig) *HwDropTask {
	return &HwDropTask{
		BaseTask: task.BaseTask{
			Name:     "netdev_hw",
			Interval: cfg.Net.HwDrop.Interval,
		},
		cfg:         cfg,
		SysClassNet: "/sys/class/net",
	}
}

// DoCollect 扫描 /sys/class/net 并产出每设备硬件丢包累计值。
func (t *HwDropTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	entries, err := os.ReadDir(t.SysClassNet)
	if err != nil {
		return nil, fmt.Errorf("netdev_hw unsupported: %w", err)
	}
	tsNs := uint64(ts.UnixNano())
	var out []*agent.Metric
	for _, de := range entries {
		if !de.IsDir() || de.Name() == "lo" {
			continue
		}
		dev := de.Name()
		devDir := filepath.Join(t.SysClassNet, dev)
		// 只采信有物理驱动绑定的设备（device/driver symlink）；
		// 虚拟接口（veth/docker0 等）不算网卡硬件丢包。
		driverLink, err := os.Readlink(filepath.Join(devDir, "device", "driver"))
		if err != nil {
			continue
		}
		driver := filepath.Base(driverLink)
		statsDir := filepath.Join(devDir, "statistics")
		missed, missedOK := readStatUint(filepath.Join(statsDir, "rx_missed_errors"))
		dropped, droppedOK := readStatUint(filepath.Join(statsDir, "rx_dropped"))
		value, ok := hwDropValue(missed, missedOK, dropped, droppedOK)
		if !ok {
			continue
		}
		tags := map[string]string{"device": dev}
		if driver != "" {
			tags["driver"] = driver
		}
		val := float64(value)
		out = append(out, &agent.Metric{
			Name:     MetricHwRxDroppedTotal,
			NumValue: &val,
			TsNs:     tsNs,
			Tags:     tags,
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("netdev_hw unsupported: no readable driver-backed NIC statistics under %s", t.SysClassNet)
	}
	return out, nil
}

// hwDropValue 按华佗口径选择硬件丢包值：rx_missed_errors > 0 优先；否则
// 回退 rx_dropped（近似口径，软件丢包分量需 eBPF 才能剥离，help 已写明）；
// 仅 rx_missed_errors 可读时如实报其值（哪怕为 0）。
func hwDropValue(missed uint64, missedOK bool, dropped uint64, droppedOK bool) (uint64, bool) {
	switch {
	case missedOK && missed > 0:
		return missed, true
	case droppedOK:
		return dropped, true
	case missedOK:
		return missed, true
	default:
		return 0, false
	}
}

// readStatUint 读取 sysfs 统计文件（缺失/非法返回 ok=false，不伪造 0）。
func readStatUint(path string) (uint64, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
