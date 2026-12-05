package hardware

import (
	"strings"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/utils"
)

// getPCI 调用 lspci 列出 PCI 设备，每行解析为
// "<编号> <设备类型>: <厂商描述>" 三元组并构造为 Metric。
// 命令失败时返回仅含 Name 的空 MetricGroup。
func getPCI() *pb.MetricGroup {
	ok, output := utils.RunCmd("lspci")
	var metrics []*pb.Metric
	if !ok {
		return &pb.MetricGroup{Name: "pci", Metrics: metrics}
	}

	for _, line := range strings.Split(output, "\n") {
		parts := strings.Split(line, ": ")
		if len(parts) < 2 {
			continue
		}
		firstPart := strings.Split(parts[0], " ")
		if len(firstPart) < 2 { // 如果分割后长度不足，可能是有没有处理到的情况先跳过当前行
			continue
		}
		pciNum, deviceType := firstPart[0], strings.Join(firstPart[1:], " ")
		vendor := strings.TrimSpace(parts[1])
		metrics = append(metrics, &pb.Metric{
			Name:     "pci",
			StrValue: &deviceType,
			Tags: map[string]string{
				"number": pciNum,
				"vendor": vendor,
			},
		})
	}
	return &pb.MetricGroup{
		Name:    "pci",
		Metrics: metrics,
	}
}
