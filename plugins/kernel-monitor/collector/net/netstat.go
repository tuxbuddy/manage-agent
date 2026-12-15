package net

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/attrib"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/utils"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
)

// DefaultNetstatSections 是 /proc/net/netstat 的默认白名单（#70 核心项：
// Tcp 连接统计 + TcpExt 异常信号，对齐华佗 net_netstat 关键字段），
// 按源文件段分组。过滤键为**源文件原始字段名**（如 ActiveOpens、
// ListenOverflows）；指标名后缀经 SnakeCase 转换。
var DefaultNetstatSections = map[string][]string{
	"Tcp": {
		"ActiveOpens", "PassiveOpens", "AttemptFails", "EstabResets", "CurrEstab",
		"InSegs", "OutSegs", "RetransSegs", "InErrs", "OutRsts",
	},
	"TcpExt": {
		"ListenOverflows", "ListenDrops", "TCPTimeouts", "TCPLostRetransmit",
		"PruneCalled", "OfoPruned",
	},
}

// DefaultNetstatFields 是展平后的默认白名单（BuildFilter 用）。
var DefaultNetstatFields = func() []string {
	var out []string
	for _, fields := range DefaultNetstatSections {
		out = append(out, fields...)
	}
	return out
}()

// NetstatTask 是 /proc/net/netstat 采集任务（Tcp_/TcpExt_ 异常信号，#70）。
// #82 起 container_attribution.enabled=true 时按容器 netns
// （/proc/<pid>/net/netstat）增容器行，宿主行不变。
type NetstatTask struct {
	task.BaseTask
	cfg    *config.AppConfig
	filter *matcher.Filter
	// ProcPath 测试可覆写为夹具文件。
	ProcPath string
	// ContainerBase / ProcRoot 测试可覆写为夹具树；默认 /sys/fs/cgroup、/proc。
	ContainerBase string
	ProcRoot      string
}

// NewNetstatTask 创建 /proc/net/netstat 采集任务。
func NewNetstatTask(cfg *config.AppConfig) *NetstatTask {
	return &NetstatTask{
		BaseTask: task.BaseTask{
			Name:     "netstat",
			Interval: cfg.Net.Netstat.Interval,
		},
		cfg:           cfg,
		filter:        cfg.BuildFilter("netstat", DefaultNetstatFields),
		ProcPath:      "/proc/net/netstat",
		ContainerBase: "/sys/fs/cgroup",
		ProcRoot:      "/proc",
	}
}

// DoCollect 读取 /proc/net/netstat 并按过滤器产出指标。
func (t *NetstatTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	content, err := utils.ReadFile(t.ProcPath)
	if err != nil {
		return nil, err
	}
	sections, err := ParseNetstat(content)
	if err != nil {
		return nil, err
	}
	tsNs := uint64(ts.UnixNano())
	out := t.ToMetrics(sections, tsNs)
	// 容器行（#82）：逐容器 netns 的 /proc/<pid>/net/netstat；开关默认关零读文件。
	for _, e := range attrib.Scan(t.cfg, t.ContainerBase) {
		raw, ok := attrib.NetnsFile(t.ProcRoot, e, "netstat")
		if !ok {
			continue
		}
		cs, err := ParseNetstat(raw)
		if err != nil {
			continue
		}
		out = append(out, t.toContainerMetrics(cs, attrib.Tags(e.Attr), tsNs)...)
	}
	return out, nil
}

// toContainerMetrics 把容器 netns 的 netstat 段转成
// kernel_monitor.container.netstat.<section>.<snake>（过滤键同宿主行为
// 原始字段名）。
func (t *NetstatTask) toContainerMetrics(sections map[string]map[string]float64, tags map[string]string, tsNs uint64) []*agent.Metric {
	var out []*agent.Metric
	for section, fields := range sections {
		sec := sectionSuffix(section)
		for name, v := range fields {
			if !t.filter.Allow(name) {
				continue
			}
			val := v
			out = append(out, &agent.Metric{
				Name:     "kernel_monitor.container.netstat." + sec + "." + SnakeCase(name),
				NumValue: &val,
				TsNs:     tsNs,
				Tags:     tags,
			})
		}
	}
	return out
}

// ParseNetstat 解析 /proc/net/netstat 文本为 section → (原始字段名 → 值)。
// 只收 Tcp / TcpExt 两段（Ip/Icmp/IpExt 等不在本轮范围，#70 D1 白名单先行）。
//
// 文件形态为成对行：
//
//	Tcp: RtoAlgorithm RtoMin ... OutRsts   ← 表头行（字段名）
//	Tcp: 1 200 ... 10                       ← 数值行
//
// 纯函数：夹具化单测与字典对账用。
func ParseNetstat(content string) (map[string]map[string]float64, error) {
	sections := map[string]map[string]float64{}
	var curSection string
	var curNames []string

	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasSuffix(fields[0], ":") {
			continue
		}
		section := strings.TrimSuffix(fields[0], ":")
		if section != "Tcp" && section != "TcpExt" {
			continue
		}
		body := fields[1:]
		if len(body) > 0 {
			if _, err := strconv.ParseFloat(body[0], 64); err != nil {
				// 表头行：记录字段名序列，等下一行数值行配对
				curSection = section
				curNames = body
				continue
			}
		}
		// 数值行：与最近的同段表头行配对
		if section != curSection || len(curNames) == 0 {
			continue
		}
		if sections[section] == nil {
			sections[section] = map[string]float64{}
		}
		for i, name := range curNames {
			if i >= len(body) {
				break
			}
			v, err := strconv.ParseFloat(body[i], 64)
			if err != nil {
				continue // 个别非数值（如 MaxConn=-1 以外的异常）跳过该字段
			}
			sections[section][name] = v
		}
		curNames = nil
	}
	if len(sections) == 0 {
		return nil, fmt.Errorf("netstat: no Tcp/TcpExt sections")
	}
	return sections, nil
}

// toMetrics 按过滤器放行的字段产出指标。
// 指标名：kernel_monitor.netstat.<section>.<snake_case(field)>（如
// kernel_monitor.netstat.tcp.active_opens、kernel_monitor.netstat.tcp_ext.listen_overflows）；
// 过滤键为原始字段名（ActiveOpens）。白名单外/内核缺字段缺席——不伪造 0。
func (t *NetstatTask) ToMetrics(sections map[string]map[string]float64, tsNs uint64) []*agent.Metric {
	var out []*agent.Metric
	for section, fields := range sections {
		sec := sectionSuffix(section)
		for name, v := range fields {
			if !t.filter.Allow(name) {
				continue
			}
			val := v
			out = append(out, &agent.Metric{
				Name:     "kernel_monitor.netstat." + sec + "." + SnakeCase(name),
				NumValue: &val,
				TsNs:     tsNs,
			})
		}
	}
	return out
}

// sectionSuffix 把 /proc/net/netstat 的段名转成指标名片段：
// Tcp → tcp，TcpExt → tcp_ext（可读性优于 tcpext）。
func sectionSuffix(section string) string {
	if section == "TcpExt" {
		return "tcp_ext"
	}
	return strings.ToLower(section)
}

// SnakeCase 把内核的 CamelCase 字段名转成指标后缀（小写下划线）：
//
//	ActiveOpens → active_opens
//	InSegs → in_segs
//	TCPTimeouts → tcp_timeouts（大写缩写段后紧跟小写词时切分）
//	TCPLostRetransmit → tcp_lost_retransmit
//
// 切分规则：大写字母前是小写/数字 → 分词；或前一个字母是大写且当前字母
// 后面紧跟小写（缩写段结束，如 TCP|To 中的 T）→ 分词。
func SnakeCase(s string) string {
	var b strings.Builder
	runes := []rune(s)
	for i, r := range runes {
		if unicode.IsUpper(r) && i > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) ||
				(unicode.IsUpper(prev) && nextLower) {
				b.WriteByte('_')
			}
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}
