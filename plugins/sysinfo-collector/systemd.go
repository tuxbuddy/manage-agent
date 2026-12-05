package main

import (
	"strings"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/utils"
)

// GetSystemd 获取systemd版本以及所有服务名称和状态
func GetSystemd() *pb.MetricGroup {
	var version string
	var metrics []*pb.Metric
	ok, output := utils.RunCmd("systemctl", "--version")
	if ok {
		version = strings.Split(output, "\n")[0]
	} else {
		version = ""
	}
	metrics = append(metrics, &pb.Metric{
		Name:     "systemd_version",
		StrValue: &version,
	})
	ok, output = utils.RunCmd("systemctl", "list-unit-files")
	if !ok {
		return &pb.MetricGroup{
			Name:    "systemd",
			Metrics: metrics,
		}
	}
	lines := strings.Split(output, "\n")
	for _, line := range lines[1 : len(lines)-2] {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		metrics = append(metrics, &pb.Metric{
			Name:     "systemd_unit",
			StrValue: &fields[0],
			Tags: map[string]string{
				"state": fields[1],
			},
		})
	}
	//读取systemctl服务的状态
	ok, serOutput := utils.RunCmd("systemctl", "list-units", "--type=service")
	if !ok {
		return &pb.MetricGroup{
			Name:    "systemd",
			Metrics: metrics,
		}
	}

	serLines := strings.Split(serOutput, "\n")
	for _, line := range serLines[1 : len(serLines)-2] {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		metrics = append(metrics, &pb.Metric{
			Name:     "systemd_service",
			StrValue: &fields[0],
			Tags: map[string]string{
				"active": fields[2], // ACTIVE
				"sub":    fields[3], // SUB
			},
		})

	}
	return &pb.MetricGroup{
		Name:    "systemd",
		Metrics: metrics,
	}
}
