package net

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
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
)

// DefaultSockstatFields 是 /proc/net/sockstat 的默认白名单（#70 核心项：
// TCP 连接状态全集 + UDP/RAW/UNIX 的在用数；mem 为内核页数，如实不换算）。
// 过滤键形态：<proto>.<field>，小写，如 "tcp.mem"。
var DefaultSockstatFields = []string{
	"tcp.inuse", "tcp.orphan", "tcp.tw", "tcp.alloc", "tcp.mem",
	"udp.inuse", "udp.mem",
	"udplite.inuse",
	"raw.inuse",
	"unix.inuse",
}

// SockstatTask 是 /proc/net/sockstat 采集任务（#70）。
// #82 起 container_attribution.enabled=true 时按容器 netns
// （/proc/<pid>/net/sockstat）增容器行，宿主行不变。
type SockstatTask struct {
	task.BaseTask
	cfg    *config.AppConfig
	filter *matcher.Filter
	// ProcPath 测试可覆写为夹具文件。
	ProcPath string
	// ContainerBase / ProcRoot 测试可覆写为夹具树；默认 /sys/fs/cgroup、/proc。
	ContainerBase string
	ProcRoot      string
}

// NewSockstatTask 创建 /proc/net/sockstat 采集任务。
func NewSockstatTask(cfg *config.AppConfig) *SockstatTask {
	return &SockstatTask{
		BaseTask: task.BaseTask{
			Name:     "sockstat",
			Interval: cfg.Net.Sockstat.Interval,
		},
		cfg:           cfg,
		filter:        cfg.BuildFilter("sockstat", DefaultSockstatFields),
		ProcPath:      "/proc/net/sockstat",
		ContainerBase: "/sys/fs/cgroup",
		ProcRoot:      "/proc",
	}
}

// DoCollect 读取 /proc/net/sockstat 并按过滤器产出指标。
func (t *SockstatTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	content, err := utils.ReadFile(t.ProcPath)
	if err != nil {
		return nil, err
	}
	pairs, err := ParseSockstat(content)
	if err != nil {
		return nil, err
	}
	tsNs := uint64(ts.UnixNano())
	out := t.ToMetrics(pairs, tsNs)
	// 容器行（#82）：逐容器 netns 的 /proc/<pid>/net/sockstat；开关默认关零读文件。
	for _, e := range attrib.Scan(t.cfg, t.ContainerBase) {
		raw, ok := attrib.NetnsFile(t.ProcRoot, e, "sockstat")
		if !ok {
			continue
		}
		cp, err := ParseSockstat(raw)
		if err != nil {
			continue
		}
		out = append(out, t.toContainerMetrics(cp, attrib.Tags(e.Attr), tsNs)...)
	}
	return out, nil
}

// toContainerMetrics 把容器 netns 的 sockstat 键转成
// kernel_monitor.container.sockstat.<proto>.<field>（过滤键同宿主行）。
func (t *SockstatTask) toContainerMetrics(pairs map[string]float64, tags map[string]string, tsNs uint64) []*agent.Metric {
	var out []*agent.Metric
	for key, v := range pairs {
		if !t.filter.Allow(key) {
			continue
		}
		val := v
		out = append(out, &agent.Metric{
			Name:     "kernel_monitor.container.sockstat." + key,
			NumValue: &val,
			TsNs:     tsNs,
			Tags:     tags,
		})
	}
	return out
}

// ParseSockstat 解析 /proc/net/sockstat 文本为 "<proto>.<field>" → 值。
// 行形态：`TCP: inuse 3 orphan 0 tw 0 alloc 2 mem 2`（proto 小写、成对键值）。
// 纯函数：夹具化单测与字典对账用。
func ParseSockstat(content string) (map[string]float64, error) {
	res := map[string]float64{}
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasSuffix(fields[0], ":") {
			continue
		}
		proto := strings.ToLower(strings.TrimSuffix(fields[0], ":"))
		rest := fields[1:]
		for i := 0; i+1 < len(rest); i += 2 {
			// 键必须是标识符形态：FRAG 等行是裸数字对（无键），直接放弃本行
			if key := rest[i]; !isSockstatKey(key) {
				break
			}
			v, err := strconv.ParseFloat(rest[i+1], 64)
			if err != nil {
				// 键值对错位（个别内核字段增减）：本行剩余放弃，不整体失败
				break
			}
			res[proto+"."+rest[i]] = v
		}
	}
	if len(res) == 0 {
		return nil, fmt.Errorf("sockstat: no valid pairs")
	}
	return res, nil
}

// isSockstatKey 判断是否为合法字段键（字母开头的标识符；
// 排除 FRAG 行的裸数字对）。
func isSockstatKey(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9', r == '_':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// toMetrics 按过滤器放行的键产出指标。
// 指标名：kernel_monitor.sockstat.<proto>.<field>；无标签（proto/field 在名中）。
// 白名单外/内核缺行的键缺席——不伪造 0。
func (t *SockstatTask) ToMetrics(pairs map[string]float64, tsNs uint64) []*agent.Metric {
	var out []*agent.Metric
	for key, v := range pairs {
		if !t.filter.Allow(key) {
			continue
		}
		val := v
		out = append(out, &agent.Metric{
			Name:     "kernel_monitor.sockstat." + key,
			NumValue: &val,
			TsNs:     tsNs,
		})
	}
	return out
}
