package hardware

import (
	"os"
	"path/filepath"
	"strings"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
)

// dmiIDPath 是内核导出的 DMI（SMBIOS）字符串的 sysfs 目录。
var dmiIDPath = "/sys/devices/virtual/dmi/id"

// dmiMetrics 按 fields 给出的（指标名, sysfs 文件名）顺序读取 DMI 字段并构造指标。
// 用于系统没有安装 dmidecode 时回退：字段读取失败或内容为空时跳过。
func dmiMetrics(fields ...[2]string) []*pb.Metric {
	var metrics []*pb.Metric
	for _, field := range fields {
		data, err := os.ReadFile(filepath.Join(dmiIDPath, field[1]))
		if err != nil {
			continue
		}
		val := strings.TrimSpace(string(data))
		if val == "" {
			continue
		}
		metrics = append(metrics, &pb.Metric{
			Name:     field[0],
			StrValue: &val,
		})
	}
	return metrics
}
