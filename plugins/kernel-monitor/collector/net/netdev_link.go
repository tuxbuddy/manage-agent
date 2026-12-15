package net

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// NetDevLinkTask 是网卡链路层健康采集任务（manage-agent#92）：
// /sys/class/net/*/{speed,duplex,operstate,carrier,carrier_changes,mtu} +
// bond 的 /sys/class/net/<bond>/bonding/{slaves,active_slave,mode,mii_status}。
//
// 开关：netdev_link.enabled 默认 false（未开启不注册任务、零读 sysfs、零序
// 列）；开启后接口数 × ~6 条 + bond 数 × 4 条（device 标签有界 = 网卡数）。
// 与 #85 边界：#85（hw_drop/qdisc/rdma_link）是队列/丢包/RDMA 面，本任务是
// 链路协商与 bond 拓扑；ethtool -S/-i 归按需诊断（不 exec 外部命令，无特权
// 依赖——issue D2 建议）。
//
// 口径：speed/duplex 对虚拟网卡（veth/lo/bridge）通常返回 -1/EINVAL/缺席 →
// 这两条指标缺席（不伪造 -1/unknown 值），operstate/carrier/mtu 照常产出；
// speed 文件单位 Mbps 原文输出。carrier_changes_total 是内核累计计数
// （counter 语义，不能 rate 归零重置）。
type NetDevLinkTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// SysNetDir 测试可覆写为夹具目录（默认 /sys/class/net）。
	SysNetDir string
}

// NewNetDevLinkTask 创建网卡链路层采集任务（调用方保证 enabled+interval）。
func NewNetDevLinkTask(cfg *config.AppConfig) *NetDevLinkTask {
	return &NetDevLinkTask{
		BaseTask: task.BaseTask{
			Name:     "netdev_link",
			Interval: cfg.Net.NetDevLink.Interval,
		},
		cfg:       cfg,
		SysNetDir: "/sys/class/net",
	}
}

// DoCollect 遍历 /sys/class/net/* 产出链路协商与 bond 拓扑指标。
func (t *NetDevLinkTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	entries, err := os.ReadDir(t.SysNetDir)
	if err != nil {
		return nil, fmt.Errorf("netdev_link unsupported: %s: %w", t.SysNetDir, err)
	}
	tsNs := uint64(ts.UnixNano())
	var out []*agent.Metric

	var names []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // 产出顺序稳定（device 标签有界 = 接口数）

	for _, dev := range names {
		dir := filepath.Join(t.SysNetDir, dev)
		num := func(name string, v float64) {
			val := v
			out = append(out, &agent.Metric{Name: name, NumValue: &val, TsNs: tsNs,
				Tags: map[string]string{"device": dev}})
		}
		txt := func(name, v string) {
			out = append(out, &agent.Metric{Name: name, StrValue: &v, TsNs: tsNs,
				Tags: map[string]string{"device": dev}})
		}

		// speed：Mbps 整数；"-1"（虚拟/未协商）→ 缺席，不伪造 -1。
		if v, ok := readNetDevInt(filepath.Join(dir, "speed")); ok && v >= 0 {
			num("kernel_monitor.netdev.speed_mbps", v)
		}
		// duplex：half/full/unknown（文件存在即产出，unknown 是内核原文）。
		if s, ok := readNetDevText(filepath.Join(dir, "duplex")); ok {
			txt("kernel_monitor.netdev.duplex", s)
		}
		if s, ok := readNetDevText(filepath.Join(dir, "operstate")); ok && s != "" {
			txt("kernel_monitor.netdev.operstate", s)
		}
		// carrier：0/1（lo 等无 carrier 文件 → 缺席）。
		if v, err := strconv.ParseFloat(strings.TrimSpace(readAll(filepath.Join(dir, "carrier"))), 64); err == nil {
			num("kernel_monitor.netdev.carrier", v)
		}
		// carrier_changes：内核累计计数（counter）。
		if v, ok := readNetDevInt(filepath.Join(dir, "carrier_changes")); ok {
			num("kernel_monitor.netdev.carrier_changes_total", v)
		}
		if v, ok := readNetDevInt(filepath.Join(dir, "mtu")); ok {
			num("kernel_monitor.netdev.mtu", v)
		}

		// bond 拓扑（仅带 bonding/ 控制目录的设备）。
		bondDir := filepath.Join(dir, "bonding")
		if !utilsIsDir(bondDir) {
			continue
		}
		if s, ok := readNetDevText(filepath.Join(bondDir, "slaves")); ok {
			num("kernel_monitor.bond.slaves_total", float64(len(strings.Fields(s))))
		}
		if s, ok := readNetDevText(filepath.Join(bondDir, "active_slave")); ok && s != "" {
			txt("kernel_monitor.bond.active_slave", s)
		}
		if s, ok := readNetDevText(filepath.Join(bondDir, "mode")); ok && s != "" {
			// mode 文件形如 "active-backup 1"，取第一个 token（策略名）。
			txt("kernel_monitor.bond.mode", strings.Fields(s)[0])
		}
		if s, ok := readNetDevText(filepath.Join(bondDir, "mii_status")); ok && s != "" {
			txt("kernel_monitor.bond.mii_status", s)
		}
	}

	if len(out) == 0 {
		// /sys/class/net 存在但一个接口都读不出（极端容器环境）→ unsupported。
		return nil, fmt.Errorf("netdev_link unsupported: no readable interface state under %s", t.SysNetDir)
	}
	return out, nil
}

// readNetDevInt 读 sysfs 整数文件（speed/mtu/carrier_changes；缺失/非数值/
// 负值哨兵 → ok=false 跳过）。
func readNetDevInt(path string) (float64, bool) {
	raw := strings.TrimSpace(readAll(path))
	if raw == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// readNetDevText 读 sysfs 文本文件（TrimSpace；缺失/空 → ok=false）。
func readNetDevText(path string) (string, bool) {
	s := strings.TrimSpace(readAll(path))
	if s == "" {
		return "", false
	}
	return s, true
}

// readAll 读文件为字符串，错误返回空串（调用方判空跳过）。
func readAll(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(raw)
}

// utilsIsDir 目录存在性判断（与 qdisc/hw_drop 的 utils 用法一致，避免为
// 一个 os.Stat 引整包 utils 依赖）。
func utilsIsDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}
