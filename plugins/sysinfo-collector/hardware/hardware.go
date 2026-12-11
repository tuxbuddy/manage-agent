// Package hardware 获取硬件信息
package hardware

import (
	pb "github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// GetHardwares 获取所有硬件信息指标
func GetHardwares() []*pb.MetricGroup {
	biosGroup := getBIOS()
	baseboardGroup := getBaseboard()
	pciGroup := getPCI()
	cpuGroup := getCPU()
	memGroup := getMem()
	diskGroup := getDisk()
	netGroup := getNet()

	return []*pb.MetricGroup{
		biosGroup,
		baseboardGroup,
		pciGroup,
		cpuGroup,
		memGroup,
		diskGroup,
		netGroup,
	}
}
