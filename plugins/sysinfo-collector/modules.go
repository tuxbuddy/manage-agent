package main

import (
	"strings"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
)

// GetModules 获取内核模块
func GetModules() *pb.MetricGroup {
	_, contents, _ := readFileWithDefaultRet("/proc/modules", "")
	lines := strings.Split(contents, "\n")
	var modules []*pb.Metric
	for _, line := range lines {
		parts := strings.Split(line, " ")
		if len(parts) < 6 {
			continue
		}
		modules = append(modules, &pb.Metric{
			Name:     "module",
			StrValue: &parts[0],
			Tags: map[string]string{
				"size":         parts[1],
				"load_count":   parts[2],
				"dependencies": parts[3],
				"status":       parts[4],
				"offset":       parts[5],
			},
		})
	}

	return &pb.MetricGroup{
		Name:    "modules",
		Metrics: modules,
	}
}
