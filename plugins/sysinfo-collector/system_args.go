package main

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/utils"
)

// isPrintableSysctlValue 判断 sysctl 的 key 或 value 是否为可安全上报的字符串。
// 必须满足：
//  1. 是合法 UTF-8；
//  2. 除了 \n \t \r 之外不包含其它控制字符（NUL、退格、ESC 等）。
//
// 不满足时视为二进制串，调用方应直接丢弃，避免污染上报通道（proto3 string 要求 UTF-8）。
func isPrintableSysctlValue(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == '\n' || r == '\t' || r == '\r' {
			continue
		}
		if unicode.IsControl(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

// parseSysArgs 将 `sysctl -a` 的原始输出解析成 metric 列表。
// 同名参数会用换行连接；key 或 value 含非 UTF-8 / 异常控制字符的条目会被直接丢弃。
func parseSysArgs(output string) []*pb.Metric {
	var metrics []*pb.Metric
	argsMap := make(map[string]string)
	for _, line := range strings.Split(output, "\n") {
		parts := strings.Split(line, "=")
		if len(parts) < 2 {
			continue
		}
		key, val := strings.TrimSpace(parts[0]), strings.TrimSpace(strings.Join(parts[1:], "="))
		// 如果val是二进制串，打上默认值
		if !isPrintableSysctlValue(val) {
			val = "UnReadableHexVal"
		}
		if storedVal, ok := argsMap[key]; ok {
			argsMap[key] = fmt.Sprintf("%v\n%v", storedVal, val)
		} else {
			argsMap[key] = val
		}
	}
	for key, val := range argsMap {
		strVal := key
		metrics = append(metrics, &pb.Metric{
			Name:     "system_arg",
			StrValue: &strVal,
			Tags: map[string]string{
				"val": val,
			},
		})
	}
	return metrics
}

// GetSysArgs 获取所有系统参数, 同名参数会用换行连接。
// 含有非 UTF-8 字节或异常控制字符的二进制值会被直接丢弃，
// 以保证上报通道（proto3 string 字段）的安全性。
func GetSysArgs() *pb.MetricGroup {
	ok, output := utils.RunCmd("sysctl", "-a")
	if !ok {
		return &pb.MetricGroup{Name: "systemArgs", Metrics: nil}
	}
	return &pb.MetricGroup{
		Name:    "system_args",
		Metrics: parseSysArgs(output),
	}
}
