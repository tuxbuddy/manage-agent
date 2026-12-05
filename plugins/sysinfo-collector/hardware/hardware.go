// Package hardware 获取硬件信息
package hardware

import (
	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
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
