package net

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/utils"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// TcpMemoryTask 是 TCP 内存水位采集任务（#70 net_tcp_memory：
// sockstat 的 TCP mem 用量 × sysctl net.ipv4.tcp_mem 高水位）。
type TcpMemoryTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// sockstatPath / tcpMemPath 测试可覆写为夹具文件。
	sockstatPath string
	tcpMemPath   string
}

// NewTcpMemoryTask 创建 TCP 内存水位采集任务。
func NewTcpMemoryTask(cfg *config.AppConfig) *TcpMemoryTask {
	return &TcpMemoryTask{
		BaseTask: task.BaseTask{
			Name:     "tcp_memory",
			Interval: cfg.Net.TcpMemory.Interval,
		},
		cfg:          cfg,
		sockstatPath: "/proc/net/sockstat",
		tcpMemPath:   "/proc/sys/net/ipv4/tcp_mem",
	}
}

// DoCollect 读取 sockstat + tcp_mem 并产出水位指标。
func (t *TcpMemoryTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	sockstat, err := utils.ReadFile(t.sockstatPath)
	if err != nil {
		return nil, err
	}
	tcpMem, err := utils.ReadFile(t.tcpMemPath)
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
	return BuildTcpMemoryMetrics(usagePages, limitPages, uint64(ts.UnixNano())), nil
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
