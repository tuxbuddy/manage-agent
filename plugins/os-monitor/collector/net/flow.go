package net

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/utils"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// FlowTask 网络流量采集任务
type FlowTask struct {
	task.BaseTask
	cfg       *config.AppConfig
	lastStats map[string]*NetStats
	lastTime  time.Time
}

// NetStats 网络统计信息
type NetStats struct {
	RxBytes   uint64
	TxBytes   uint64
	RxPackets uint64
	TxPackets uint64
	RxDropped uint64
	TxDropped uint64
}

// NewFlowTask 创建网络流量采集任务
func NewFlowTask(cfg *config.AppConfig) *FlowTask {
	return &FlowTask{
		BaseTask: task.BaseTask{
			Name:        "net_flow",
			Interval:    cfg.Net.Flow.Interval,
			LastRunTime: time.Time{},
		},
		cfg:       cfg,
		lastStats: make(map[string]*NetStats),
	}
}

// DoCollect 收集网络流量数据
func (f *FlowTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	devices, err := f.getTargetNetDevice()
	if err != nil {
		return nil, err
	}

	currentStats, err := f.getFlows(devices)
	if err != nil {
		return nil, err
	}

	if f.lastTime.IsZero() {
		// 第一次运行只建基线、不产出样本：不算采集失败
		//（#75 自观测口径：success=1、零样本，避免每次重启都误报失败）
		f.lastStats = currentStats
		f.lastTime = ts
		return nil, nil
	}

	// 计算时间差(秒)
	duration := ts.Sub(f.lastTime).Seconds()
	if duration <= 0 {
		return nil, fmt.Errorf("invalid time duration")
	}

	metrics, err := BuildFlowMetrics(f.lastStats, currentStats, uint64(ts.UnixNano()))
	// 更新上次统计信息（无论成败都推进基线，避免卡在旧数据）
	f.lastStats = currentStats
	f.lastTime = ts
	return metrics, err
}

// BuildFlowMetrics 基于两次网卡统计采样计算流量差分指标。
// 抽成纯函数：便于字典对账（manage-agent#76 采集面指标字典）与夹具化单测。
func BuildFlowMetrics(last, current map[string]*NetStats, tsNs uint64) ([]*agent.Metric, error) {
	var metrics []*agent.Metric

	for iface, cur := range current {
		prev, exists := last[iface]
		if !exists {
			continue
		}

		rxBytes := float64(cur.RxBytes - prev.RxBytes)
		txBytes := float64(cur.TxBytes - prev.TxBytes)
		rxDroped := float64(cur.RxDropped - prev.RxDropped)
		txDroped := float64(cur.TxDropped - prev.TxDropped)

		tags := map[string]string{"name": iface}
		metrics = append(metrics,
			&agent.Metric{Name: "rx_bytes", NumValue: &rxBytes, TsNs: tsNs, Tags: tags},
			&agent.Metric{Name: "tx_bytes", NumValue: &txBytes, TsNs: tsNs, Tags: tags},
			&agent.Metric{Name: "rx_dropped", NumValue: &rxDroped, TsNs: tsNs, Tags: tags},
			&agent.Metric{Name: "tx_dropped", NumValue: &txDroped, TsNs: tsNs, Tags: tags},
		)
	}

	if len(metrics) == 0 {
		return nil, fmt.Errorf("no network metrics collected")
	}
	return metrics, nil
}

func (f *FlowTask) getFlows(devices []string) (map[string]*NetStats, error) {
	if len(devices) == 0 {
		return nil, fmt.Errorf("no device")
	}
	res := make(map[string]*NetStats)

	for _, device := range devices {
		if !utils.IsFileExist(fmt.Sprintf("/sys/class/net/%v", device)) {
			continue
		}
		rxBytes, err := f.readDevStatDmi(device, "rx_bytes")
		if err != nil {
			continue
		}
		rxPackets, err := f.readDevStatDmi(device, "rx_packets")
		if err != nil {
			continue
		}
		rxDropped, err := f.readDevStatDmi(device, "rx_dropped")
		if err != nil {
			continue
		}

		txBytes, err := f.readDevStatDmi(device, "tx_bytes")
		if err != nil {
			continue
		}
		txPackets, err := f.readDevStatDmi(device, "tx_packets")
		if err != nil {
			continue
		}
		txDropped, err := f.readDevStatDmi(device, "tx_dropped")
		if err != nil {
			continue
		}

		res[device] = &NetStats{
			RxBytes:   rxBytes,
			TxBytes:   txBytes,
			RxPackets: rxPackets,
			TxPackets: txPackets,
			RxDropped: rxDropped,
			TxDropped: txDropped,
		}
	}
	return res, nil
}

// virtualNetDevicePrefixes 是容器网络 / 隧道 / 网桥等虚拟接口前缀。
// 这些接口数量随 Pod 数增长（cali*/veth*/tunl* 等），逐个上报 rx_bytes/
// tx_bytes/rx_dropped/tx_dropped 会造成高基数指标膨胀与查询变慢；监控只
// 需要宿主机物理口 / bond / 团队口（eth*/en*/bond*/team*/em*/ib* 等）。
var virtualNetDevicePrefixes = []string{
	"lo", "cali", "veth", "tunl", "flannel", "cni", "docker", "virbr",
	"br-", "vxlan", "kube-", "nodelocaldns", "dummy", "ifb", "ip6tnl",
	"sit", "gre", "erspan", "ipip", "vti",
}

func isVirtualNetDevice(name string) bool {
	for _, prefix := range virtualNetDevicePrefixes {
		if name == prefix || strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func (f *FlowTask) getTargetNetDevice() ([]string, error) {
	var res []string
	files, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return res, err
	}

	for _, file := range files {
		name := file.Name()
		if isVirtualNetDevice(name) {
			continue
		}
		res = append(res, name)
	}
	return res, nil
}

func (f *FlowTask) readDevStatDmi(device string, dmi string) (uint64, error) {
	path := fmt.Sprintf("/sys/class/net/%v/statistics/%v", device, dmi)
	if !utils.IsFileExist(path) {
		return 0, fmt.Errorf("path '%v' not exist", path)
	}
	ok, content, err := utils.ReadFileWithDefaultRet(path, "")
	if !ok {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(content), 10, 64)
}
