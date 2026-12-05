package hardware

import (
	"strings"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/utils"
)

// getBIOS 通过 `dmidecode --type bios` 解析 BIOS 厂商、版本与发布日期。
// 命令不可用时（例如未安装 dmidecode 的精简系统）退回读取内核导出的 DMI 信息；
// 两者都拿不到时返回仅包含 Name 字段的空 MetricGroup。
func getBIOS() *pb.MetricGroup {
	ok, output := utils.RunCmd("dmidecode", "--type", "bios")
	var metrics []*pb.Metric
	if !ok {
		metrics = dmiMetrics(
			[2]string{"bios_vendor", "bios_vendor"},
			[2]string{"bios_ver", "bios_version"},
			[2]string{"bios_release_date", "bios_date"},
		)
		return &pb.MetricGroup{Name: "bios", Metrics: metrics}
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "Vendor:") {
			val := strings.TrimSpace(strings.Split(strings.TrimSpace(line), ":")[1])
			metrics = append(metrics, &pb.Metric{
				Name:     "bios_vendor",
				StrValue: &val,
			})
		} else if strings.Contains(line, "Version:") {
			val := strings.TrimSpace(strings.Split(strings.TrimSpace(line), ":")[1])
			metrics = append(metrics, &pb.Metric{
				Name:     "bios_ver",
				StrValue: &val,
			})
		} else if strings.Contains(line, "Release Date:") {
			val := strings.TrimSpace(strings.Split(strings.TrimSpace(line), ":")[1])
			metrics = append(metrics, &pb.Metric{
				Name:     "bios_release_date",
				StrValue: &val,
			})
		}
	}
	return &pb.MetricGroup{
		Name:    "bios",
		Metrics: metrics,
	}
}
