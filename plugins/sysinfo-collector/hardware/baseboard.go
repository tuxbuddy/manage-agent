package hardware

import (
	"strings"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/utils"
)

// getBaseboard 通过 `dmidecode --type baseboard` 解析主板的厂商、型号、版本、序列号。
// 命令不可用时（例如未安装 dmidecode 的精简系统）退回读取内核导出的 DMI 信息；
// 两者都拿不到时返回仅包含 Name 字段的空 MetricGroup。
func getBaseboard() *pb.MetricGroup {
	ok, output := utils.RunCmd("dmidecode", "--type", "baseboard")
	var metrics []*pb.Metric
	if !ok {
		metrics = dmiMetrics(
			[2]string{"baseboard_manufacturer", "board_vendor"},
			[2]string{"baseboard_product_name", "board_name"},
			[2]string{"baseboard_version", "board_version"},
			[2]string{"baseboard_serial_number", "board_serial"},
		)
		return &pb.MetricGroup{Name: "baseboard", Metrics: metrics}
	}

	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "Manufacturer:") {
			val := strings.TrimSpace(strings.Split(strings.TrimSpace(line), ":")[1])
			metrics = append(metrics, &pb.Metric{
				Name:     "baseboard_manufacturer",
				StrValue: &val,
			})
		} else if strings.Contains(line, "Product Name:") {
			val := strings.TrimSpace(strings.Split(strings.TrimSpace(line), ":")[1])
			metrics = append(metrics, &pb.Metric{
				Name:     "baseboard_product_name",
				StrValue: &val,
			})
		} else if strings.Contains(line, "Version:") {
			val := strings.TrimSpace(strings.Split(strings.TrimSpace(line), ":")[1])
			metrics = append(metrics, &pb.Metric{
				Name:     "baseboard_version",
				StrValue: &val,
			})
		} else if strings.Contains(line, "Serial Number:") {
			val := strings.TrimSpace(strings.Split(strings.TrimSpace(line), ":")[1])
			metrics = append(metrics, &pb.Metric{
				Name:     "baseboard_serial_number",
				StrValue: &val,
			})
		}
	}
	return &pb.MetricGroup{
		Name:    "baseboard",
		Metrics: metrics,
	}
}
