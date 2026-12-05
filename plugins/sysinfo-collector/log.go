package main

import (
	"strings"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/utils"
)

// kernelLogLines 是上报的内核日志最大行数。
const kernelLogLines = 200

// kernelLogFallback 是 dmesg 命令不可用时回退读取的日志文件。
// systemd 系发行版默认不再把内核日志落盘到该文件，因此它只作为兜底。
const kernelLogFallback = "/var/log/dmesg"

// GetLog 获取最新 200 行内核日志。
// 优先读取内核环形缓冲区（dmesg），各类发行版上都可用；读取失败
// （非 root、容器内受限等）时回退到 /var/log/dmesg 文件。
func GetLog() *pb.MetricGroup {
	content, ok := readKernelLog()
	if !ok {
		content = "unable to read kernel log: dmesg and " + kernelLogFallback + " are both unavailable"
	}
	metrics := []*pb.Metric{{
		Name:     "dmesg",
		StrValue: &content,
	}}
	return &pb.MetricGroup{
		Name:    "log",
		Metrics: metrics,
	}
}

// readKernelLog 返回内核日志的最后 kernelLogLines 行；两个来源都读不到时 ok 为 false。
func readKernelLog() (string, bool) {
	if ok, output := utils.RunCmd("dmesg"); ok && output != "" {
		return tailLines(output, kernelLogLines), true
	}
	if ok, content, _ := readFileWithDefaultRet(kernelLogFallback, ""); ok && content != "" {
		return tailLines(content, kernelLogLines), true
	}
	return "", false
}

// tailLines 保留内容的最后 n 行；n 非正数时返回空串。
func tailLines(content string, n int) string {
	if n <= 0 {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(content), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
