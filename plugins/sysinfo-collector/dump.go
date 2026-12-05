package main

import (
	"fmt"
	"os"
	"strings"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
)

const (
	// dumpEnv 打开"只采集、不上报"的排查模式：设为非空值时把采集结果打印到
	// 标准输出而不连接 agent，用于在目标机器上确认实际能采到什么。
	dumpEnv = "SYSINFO_COLLECTOR_DUMP"
	// dumpSampleLimit 是排查模式下每个指标组最多输出的指标条数；base_info 不受限。
	dumpSampleLimit = 5
	// dumpValueLimit 是单条指标值的最大字符数，超出部分以省略号代替。
	dumpValueLimit = 120
)

// dumpEnabled 报告是否开启了排查模式。
func dumpEnabled() bool {
	return os.Getenv(dumpEnv) != ""
}

// dumpGroups 把采集结果按指标组打印到标准输出：每组一行条数，
// base_info 输出全部指标，其余组只输出前几条作为样例。
func dumpGroups(groups []*pb.MetricGroup) {
	for _, group := range groups {
		fmt.Printf("group=%s metrics=%d\n", group.Name, len(group.Metrics))
		limit := dumpSampleLimit
		if group.Name == "base_info" {
			limit = len(group.Metrics)
		}
		for i, metric := range group.Metrics {
			if i >= limit {
				break
			}
			line := fmt.Sprintf("  %s=%s", metric.Name, dumpValue(metric))
			if len(metric.Tags) > 0 {
				line += fmt.Sprintf(" %v", metric.Tags)
			}
			fmt.Println(line)
		}
	}
}

// dumpValue 返回适合单行展示的指标值：多行内容压成一行并标注行数，超长时截断。
func dumpValue(metric *pb.Metric) string {
	value := ""
	switch {
	case metric.StrValue != nil:
		value = *metric.StrValue
	case metric.NumValue != nil:
		value = fmt.Sprintf("%g", *metric.NumValue)
	}
	if lines := strings.Count(value, "\n"); lines > 0 {
		value = fmt.Sprintf("[+%d lines] ", lines) + strings.ReplaceAll(value, "\n", "\\n")
	}
	if runes := []rune(value); len(runes) > dumpValueLimit {
		value = string(runes[:dumpValueLimit]) + "..."
	}
	return value
}
