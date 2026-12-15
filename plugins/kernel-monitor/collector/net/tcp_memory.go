package net

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/attrib"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/utils"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// TcpMemoryTask 是 TCP 内存水位采集任务（#70 net_tcp_memory：
// sockstat 的 TCP mem 用量 × sysctl net.ipv4.tcp_mem 高水位）。
// #82 起 container_attribution.enabled=true 时按容器 netns 的 sockstat
// 增容器行（水位限额沿用宿主 tcp_mem 高水位作参考并写入 help 说明）。
type TcpMemoryTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// SockstatPath / TcpMemPath 测试可覆写为夹具文件。
	SockstatPath string
	TcpMemPath   string
	// ContainerBase / ProcRoot 测试可覆写为夹具树；默认 /sys/fs/cgroup、/proc。
	ContainerBase string
	ProcRoot      string
}

// NewTcpMemoryTask 创建 TCP 内存水位采集任务。
func NewTcpMemoryTask(cfg *config.AppConfig) *TcpMemoryTask {
	return &TcpMemoryTask{
		BaseTask: task.BaseTask{
			Name:     "tcp_memory",
			Interval: cfg.Net.TcpMemory.Interval,
		},
		cfg:           cfg,
		SockstatPath:  "/proc/net/sockstat",
		TcpMemPath:    "/proc/sys/net/ipv4/tcp_mem",
		ContainerBase: "/sys/fs/cgroup",
		ProcRoot:      "/proc",
	}
}

// DoCollect 读取 sockstat + tcp_mem 并产出水位指标。
func (t *TcpMemoryTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	sockstat, err := utils.ReadFile(t.SockstatPath)
	if err != nil {
		return nil, err
	}
	tcpMem, err := utils.ReadFile(t.TcpMemPath)
	if err != nil {
		return nil, fmt.Errorf("tcp_mem unsupported: %w", err)
	}
	usagePages, err := ParseTcpSockstatMem(sockstat)
	if err != nil {
		return nil, err
	}
	limitPages, err := ParseTcpMemLimit(tcpMem)
	if err != nil {
		return nil, err
	}
	tsNs := uint64(ts.UnixNano())
	out := BuildTcpMemoryMetrics(usagePages, limitPages, tsNs)
	// 容器行（#82）：逐容器 netns 的 sockstat TCP mem；开关默认关零读文件。
	for _, e := range attrib.Scan(t.cfg, t.ContainerBase) {
		raw, ok := attrib.NetnsFile(t.ProcRoot, e, "sockstat")
		if !ok {
			continue
		}
		cUsage, err := ParseTcpSockstatMem(raw)
		if err != nil {
			continue
		}
		out = append(out, BuildContainerTcpMemoryMetrics(cUsage, limitPages, attrib.Tags(e.Attr), tsNs)...)
	}
	return out, nil
}

// BuildContainerTcpMemoryMetrics 构造容器 TCP 内存水位四件套
// （kernel_monitor.container.tcp_memory.*）。usage 来自容器 netns 的
// sockstat TCP mem；limit/usage_percent 沿用宿主 net.ipv4.tcp_mem 高水位
// 作参考（per-netns sysctl 无法在进程外读取，help 已注明）。
func BuildContainerTcpMemoryMetrics(usagePages, limitPages float64, tags map[string]string, tsNs uint64) []*agent.Metric {
	usageBytes := usagePages * float64(os.Getpagesize())
	percent := 0.0
	if limitPages > 0 {
		percent = usagePages / limitPages * 100.0
	}
	return []*agent.Metric{
		{Name: "kernel_monitor.container.tcp_memory.usage_pages", NumValue: &usagePages, TsNs: tsNs, Tags: tags},
		{Name: "kernel_monitor.container.tcp_memory.usage_bytes", NumValue: &usageBytes, TsNs: tsNs, Tags: tags},
		{Name: "kernel_monitor.container.tcp_memory.limit_pages", NumValue: &limitPages, TsNs: tsNs, Tags: tags},
		{Name: "kernel_monitor.container.tcp_memory.usage_percent", NumValue: &percent, TsNs: tsNs, Tags: tags},
	}
}

// ParseTcpSockstatMem 从 /proc/net/sockstat 文本取 `TCP: ... mem <pages>`。
// mem 为内核为 TCP 套接字分配的页数。
func ParseTcpSockstatMem(content string) (float64, error) {
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "TCP:") {
			continue
		}
		rest := fields[1:]
		for i := 0; i+1 < len(rest); i += 2 {
			if rest[i] == "mem" {
				v, err := strconv.ParseFloat(rest[i+1], 64)
				if err == nil {
					return v, nil
				}
			}
		}
	}
	return 0, fmt.Errorf("tcp_memory: TCP mem not found in sockstat")
}

// ParseTcpMemLimit 解析 /proc/sys/net/ipv4/tcp_mem（三个页阈值：low high max），
// 取第三个（max 高水位）作为限额——与华佗 net_tcp_memory 口径一致。
func ParseTcpMemLimit(content string) (float64, error) {
	fields := strings.Fields(content)
	if len(fields) < 3 {
		return 0, fmt.Errorf("tcp_memory: invalid tcp_mem content %q", strings.TrimSpace(content))
	}
	v, err := strconv.ParseFloat(fields[2], 64)
	if err != nil {
		return 0, fmt.Errorf("tcp_memory: parse tcp_mem limit: %w", err)
	}
	return v, nil
}

// BuildTcpMemoryMetrics 构造 TCP 内存水位四件套：
// usage_pages / usage_bytes / limit_pages / usage_percent。
// bytes 按本机页大小换算（Linux 4K/8K 如实）；limit 为 0（内核异常）时
// usage_percent 记 0（文档写明），不除零。
func BuildTcpMemoryMetrics(usagePages, limitPages float64, tsNs uint64) []*agent.Metric {
	usageBytes := usagePages * float64(os.Getpagesize())
	percent := 0.0
	if limitPages > 0 {
		percent = usagePages / limitPages * 100.0
	}
	return []*agent.Metric{
		{Name: "kernel_monitor.tcp_memory.usage_pages", NumValue: &usagePages, TsNs: tsNs},
		{Name: "kernel_monitor.tcp_memory.usage_bytes", NumValue: &usageBytes, TsNs: tsNs},
		{Name: "kernel_monitor.tcp_memory.limit_pages", NumValue: &limitPages, TsNs: tsNs},
		{Name: "kernel_monitor.tcp_memory.usage_percent", NumValue: &percent, TsNs: tsNs},
	}
}
