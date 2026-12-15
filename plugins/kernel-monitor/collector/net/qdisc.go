package net

import (
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// Qdisc 指标（manage-agent#85，对齐华佗 netdev_qdisc 口径）：
// 只采集根 qdisc（Parent == TC_H_ROOT），跳过 noqueue；device×kind 为
// 有界标签（设备数 × 每设备根 qdisc）。
const (
	// MetricQdiscBacklog 当前排队待发送字节数（gauge）。
	MetricQdiscBacklog = "kernel_monitor.qdisc.backlog"
	// MetricQdiscCurrentQueueLength 当前排队报文数（gauge）。
	MetricQdiscCurrentQueueLength = "kernel_monitor.qdisc.current_queue_length"
	// MetricQdiscOverlimitsTotal 超限次数累计（counter）。
	MetricQdiscOverlimitsTotal = "kernel_monitor.qdisc.overlimits_total"
	// MetricQdiscRequeuesTotal 重入队次数累计（counter）。
	MetricQdiscRequeuesTotal = "kernel_monitor.qdisc.requeues_total"
	// MetricQdiscDropsTotal 主动丢弃包数累计（counter）。
	MetricQdiscDropsTotal = "kernel_monitor.qdisc.drops_total"
	// MetricQdiscBytesTotal 累计发送字节数（counter）。
	MetricQdiscBytesTotal = "kernel_monitor.qdisc.bytes_total"
	// MetricQdiscPacketsTotal 累计发送包数（counter）。
	MetricQdiscPacketsTotal = "kernel_monitor.qdisc.packets_total"
)

// Linux rtnetlink / gen_stats.h 协议常量（纯解析，不依赖 x/sys）。
const (
	rtmNewQdisc              = 36
	tcMessageLen             = 20
	netlinkAttributeHdrLen   = 4
	netlinkAttributeTypeMask = 0x3fff
	rootParentHandle         = ^uint32(0)

	tcaKind       = 1
	tcaStats      = 3
	tcaStats2     = 7
	tcaStatsBasic = 1
	tcaStatsQueue = 3
	tcaStatsPkt64 = 8
)

// QdiscStats 是单个排队规则的统计样本（字段对齐 huatuo qdisc.Stats）。
// Linux 没有暴露 qdisc 统计的 sysfs 文件，真实数据源是 rtnetlink
// RTM_GETQDISC dump（tc 的同一来源）；sysfs 不伪造 qdisc 指标。
type QdiscStats struct {
	Netdev       string
	Kind         string
	Bytes        uint64
	Packets      uint64
	Parent       uint32
	Drops        uint32
	Requeues     uint32
	Overlimits   uint32
	QueueLength  uint32
	BacklogBytes uint32
}

// IsRoot 判断是否为根 qdisc（parent == TC_H_ROOT）。
func (s QdiscStats) IsRoot() bool {
	return s.Parent == rootParentHandle
}

// QdiscTask 是根 qdisc 统计采集任务（manage-agent#85）。
//
// 开关：net.qdisc.enabled 默认 false（未开启不注册任务、零读文件、零
// 序列）；rtnetlink 读取失败 → 结构化 unsupported 错误进自观测。
type QdiscTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// Read 测试可覆写为夹具函数；默认平台实现（Linux rtnetlink dump）。
	Read func() ([]QdiscStats, error)
}

// NewQdiscTask 创建 qdisc 采集任务（调用方保证 enabled+interval）。
func NewQdiscTask(cfg *config.AppConfig) *QdiscTask {
	return &QdiscTask{
		BaseTask: task.BaseTask{
			Name:     "qdisc",
			Interval: cfg.Net.Qdisc.Interval,
		},
		cfg:  cfg,
		Read: ReadQdiscStats,
	}
}

// DoCollect 读取本机 qdisc 统计并产出根 qdisc 指标。
func (t *QdiscTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	if t.Read == nil {
		t.Read = ReadQdiscStats
	}
	stats, err := t.Read()
	if err != nil {
		return nil, fmt.Errorf("qdisc unsupported: %w", err)
	}
	return BuildQdiscMetrics(stats, uint64(ts.UnixNano())), nil
}

// BuildQdiscMetrics 把 qdisc 样本转成指标：仅根 qdisc，跳过 noqueue。
// 非根 qdisc / noqueue 不计入产出（根队列口径）。
func BuildQdiscMetrics(stats []QdiscStats, tsNs uint64) []*agent.Metric {
	var out []*agent.Metric
	for _, s := range stats {
		if s.Kind == "noqueue" || !s.IsRoot() || s.Netdev == "" {
			continue
		}
		tags := map[string]string{"device": s.Netdev, "kind": s.Kind}
		add := func(name string, v float64) {
			val := v
			out = append(out, &agent.Metric{Name: name, NumValue: &val, TsNs: tsNs, Tags: tags})
		}
		add(MetricQdiscBytesTotal, float64(s.Bytes))
		add(MetricQdiscPacketsTotal, float64(s.Packets))
		add(MetricQdiscDropsTotal, float64(s.Drops))
		add(MetricQdiscRequeuesTotal, float64(s.Requeues))
		add(MetricQdiscOverlimitsTotal, float64(s.Overlimits))
		add(MetricQdiscCurrentQueueLength, float64(s.QueueLength))
		add(MetricQdiscBacklog, float64(s.BacklogBytes))
	}
	return out
}

// decodeQdiscMessage 解析一条 RTM_NEWQDISC 消息体（tcmsg + netlink attrs，
// 对齐 huatuo internal/qdisc）。纯函数：夹具化单测覆盖。
func decodeQdiscMessage(data []byte, netdevNames map[int]string) (QdiscStats, error) {
	var stat QdiscStats
	if len(data) < tcMessageLen {
		return stat, fmt.Errorf("qdisc message length is %d bytes, want at least %d", len(data), tcMessageLen)
	}
	ifindex := int(binary.LittleEndian.Uint32(data[4:8]))
	stat.Netdev = netdevNames[ifindex]
	stat.Parent = binary.LittleEndian.Uint32(data[12:16])

	var selected qdiscCounters
	var hasStats2 bool
	attrs := data[tcMessageLen:]
	for len(attrs) > 0 {
		atype, payload, rest, err := nextNetlinkAttr(attrs)
		if err != nil {
			return stat, fmt.Errorf("decode qdisc attributes: %w", err)
		}
		attrs = rest
		switch atype {
		case tcaKind:
			stat.Kind = strings.TrimRight(string(payload), "\x00")
		case tcaStats:
			legacy, err := decodeQdiscLegacyStats(payload)
			if err != nil {
				return stat, err
			}
			if !hasStats2 {
				selected = legacy
			}
		case tcaStats2:
			stats2, err := decodeQdiscStats2(payload)
			if err != nil {
				return stat, err
			}
			selected = stats2
			hasStats2 = true
		}
	}

	stat.Bytes = selected.bytes
	stat.Packets = selected.packets
	stat.Drops = selected.drops
	stat.Requeues = selected.requeues
	stat.Overlimits = selected.overlimits
	stat.QueueLength = selected.queueLength
	stat.BacklogBytes = selected.backlogBytes
	return stat, nil
}

type qdiscCounters struct {
	bytes        uint64
	packets      uint64
	drops        uint32
	requeues     uint32
	overlimits   uint32
	queueLength  uint32
	backlogBytes uint32
}

// decodeQdiscStats2 解析 TCA_STATS2 嵌套属性（basic + pkt64 + queue）。
func decodeQdiscStats2(attrs []byte) (qdiscCounters, error) {
	var c qdiscCounters
	var basicPackets uint32
	var packets64 uint64
	var hasPackets64 bool
	var prevType uint16
	for len(attrs) > 0 {
		atype, payload, rest, err := nextNetlinkAttr(attrs)
		if err != nil {
			return c, fmt.Errorf("decode qdisc statistics: %w", err)
		}
		attrs = rest
		switch atype {
		case tcaStatsBasic:
			if len(payload) < 12 {
				return c, fmt.Errorf("qdisc basic statistics length is %d bytes, want at least 12", len(payload))
			}
			c.bytes = binary.LittleEndian.Uint64(payload[0:8])
			basicPackets = binary.LittleEndian.Uint32(payload[8:12])
		case tcaStatsQueue:
			if len(payload) < 20 {
				return c, fmt.Errorf("qdisc queue statistics length is %d bytes, want at least 20", len(payload))
			}
			c.queueLength = binary.LittleEndian.Uint32(payload[0:4])
			c.backlogBytes = binary.LittleEndian.Uint32(payload[4:8])
			c.drops = binary.LittleEndian.Uint32(payload[8:12])
			c.requeues = binary.LittleEndian.Uint32(payload[12:16])
			c.overlimits = binary.LittleEndian.Uint32(payload[16:20])
		case tcaStatsPkt64:
			if len(payload) < 8 {
				return c, fmt.Errorf("qdisc 64-bit packet statistics length is %d bytes, want at least 8", len(payload))
			}
			if prevType == tcaStatsBasic {
				packets64 = binary.LittleEndian.Uint64(payload[0:8])
				hasPackets64 = true
			}
		}
		prevType = atype
	}
	c.packets = uint64(basicPackets)
	if hasPackets64 {
		c.packets = packets64
	}
	return c, nil
}

// decodeQdiscLegacyStats 解析旧内核 TCA_STATS（struct tc_stats，36 字节）。
func decodeQdiscLegacyStats(data []byte) (qdiscCounters, error) {
	if len(data) < 36 {
		return qdiscCounters{}, fmt.Errorf("legacy qdisc statistics length is %d bytes, want at least 36", len(data))
	}
	return qdiscCounters{
		bytes:        binary.LittleEndian.Uint64(data[0:8]),
		packets:      uint64(binary.LittleEndian.Uint32(data[8:12])),
		drops:        binary.LittleEndian.Uint32(data[12:16]),
		overlimits:   binary.LittleEndian.Uint32(data[16:20]),
		queueLength:  binary.LittleEndian.Uint32(data[28:32]),
		backlogBytes: binary.LittleEndian.Uint32(data[32:36]),
	}, nil
}

// nextNetlinkAttr 切分一个 rtnetlink 属性（nla_len/nla_type + 4 字节对齐）。
func nextNetlinkAttr(data []byte) (uint16, []byte, []byte, error) {
	if len(data) < netlinkAttributeHdrLen {
		return 0, nil, nil, fmt.Errorf("netlink attribute has %d bytes, want at least %d", len(data), netlinkAttributeHdrLen)
	}
	attrLen := int(binary.LittleEndian.Uint16(data[0:2]))
	if attrLen < netlinkAttributeHdrLen {
		return 0, nil, nil, fmt.Errorf("netlink attribute length is %d bytes, want at least %d", attrLen, netlinkAttributeHdrLen)
	}
	if attrLen > len(data) {
		return 0, nil, nil, fmt.Errorf("netlink attribute length is %d bytes, only %d bytes remain", attrLen, len(data))
	}
	next := (attrLen + 3) &^ 3
	if next > len(data) {
		next = len(data)
	}
	atype := binary.LittleEndian.Uint16(data[2:4]) & netlinkAttributeTypeMask
	return atype, data[netlinkAttributeHdrLen:attrLen], data[next:], nil
}
