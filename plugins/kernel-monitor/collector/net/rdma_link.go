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

// MetricRdmaLinkPrefix 是 RDMA 逐端口计数指标名前缀：后缀透传内核
// counters 目录下的原始 counter 名（#85：RDMA counter 原名透传）。
const MetricRdmaLinkPrefix = "kernel_monitor.rdma_link."

// RdmaLinkStandardCounters 是 Linux 6.6 RDMA sysfs ABI 的逐端口标准
// counter 集合（字典行同步基准；实现仍按目录文件原名透传，未知驱动
// 扩展名不重命名）。
var RdmaLinkStandardCounters = []string{
	"symbol_error", "link_error_recovery", "link_downed",
	"port_rcv_errors", "port_rcv_remote_physical_errors",
	"port_rcv_switch_relay_errors", "port_xmit_discards",
	"port_xmit_constraint_errors", "port_rcv_constraint_errors",
	"local_link_integrity_errors", "excessive_buffer_overrun_errors",
	"VL15_dropped", "port_xmit_data", "port_rcv_data",
	"port_xmit_packets", "port_rcv_packets", "port_xmit_wait",
	"unicast_rcv_packets", "unicast_xmit_packets",
	"multicast_rcv_packets", "multicast_xmit_packets",
}

// RdmaLinkTask 是 RDMA 逐端口计数采集任务（manage-agent#85）：
// 遍历 /sys/class/infiniband/<device>/ports/<port>/counters/*，指标名
// kernel_monitor.rdma_link.<counter>（原名透传），标签 device/nodeguid/
// index/num_ports/port（全部来自 sysfs，有界：设备×端口数）。
//
// 开关：net.rdma_link.enabled 默认 false（未开启不注册任务、零读文件）。
// 无 RDMA 设备/计数目录不可读 → 结构化 unsupported 错误进自观测。
type RdmaLinkTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// SysClassInfiniband 测试可覆写为夹具目录（默认 /sys/class/infiniband）。
	SysClassInfiniband string
}

// NewRdmaLinkTask 创建 RDMA link 采集任务（调用方保证 enabled+interval）。
func NewRdmaLinkTask(cfg *config.AppConfig) *RdmaLinkTask {
	return &RdmaLinkTask{
		BaseTask: task.BaseTask{
			Name:     "rdma_link",
			Interval: cfg.Net.RdmaLink.Interval,
		},
		cfg:                cfg,
		SysClassInfiniband: "/sys/class/infiniband",
	}
}

// DoCollect 扫描 RDMA 设备/端口 counters 并产出指标。
func (t *RdmaLinkTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	devices, err := os.ReadDir(t.SysClassInfiniband)
	if err != nil {
		return nil, fmt.Errorf("rdma_link unsupported: %w", err)
	}
	tsNs := uint64(ts.UnixNano())
	var out []*agent.Metric
	ordinal := 0
	for _, devEntry := range devices {
		if !devEntry.IsDir() {
			continue
		}
		dev := devEntry.Name()
		devDir := filepath.Join(t.SysClassInfiniband, dev)
		nodeGUID := strings.TrimSpace(readTextFile(filepath.Join(devDir, "node_guid")))
		index := strings.TrimSpace(readTextFile(filepath.Join(devDir, "index")))
		if index == "" {
			index = trailingDigits(dev)
		}
		if index == "" {
			index = strconv.Itoa(ordinal)
		}
		ordinal++

		portsDir := filepath.Join(devDir, "ports")
		portEntries, err := os.ReadDir(portsDir)
		if err != nil {
			continue
		}
		var ports []string
		for _, pe := range portEntries {
			if pe.IsDir() {
				ports = append(ports, pe.Name())
			}
		}
		numPorts := strconv.Itoa(len(ports))
		for _, port := range ports {
			countersDir := filepath.Join(portsDir, port, "counters")
			counterEntries, err := os.ReadDir(countersDir)
			if err != nil {
				continue
			}
			tags := map[string]string{
				"device":    dev,
				"nodeguid":  nodeGUID,
				"index":     index,
				"num_ports": numPorts,
				"port":      port,
			}
			for _, ce := range counterEntries {
				if ce.IsDir() {
					continue
				}
				name := ce.Name()
				v, ok := readStatUint(filepath.Join(countersDir, name))
				if !ok {
					continue
				}
				val := float64(v)
				out = append(out, &agent.Metric{
					Name:     MetricRdmaLinkPrefix + name,
					NumValue: &val,
					TsNs:     tsNs,
					Tags:     tags,
				})
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("rdma_link unsupported: no readable RDMA port counters under %s", t.SysClassInfiniband)
	}
	return out, nil
}

// readTextFile 尽力读取 sysfs 文本（缺失返回空串，调用方按缺失处理）。
func readTextFile(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(raw)
}

// trailingDigits 取设备名末尾数字（mlx5_0 → "0"），作为 sysfs 无 index
// 文件时 RDMA 设备 index 标签的有界候选；无数字返回空。
func trailingDigits(s string) string {
	i := len(s)
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}
	if i == len(s) {
		return ""
	}
	return s[i:]
}
