package hardware

import (
	"bufio"
	"os"
	"strconv"
	"strings"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/utils"
)

// getMem 从 /proc/meminfo 读取总内存（字节），并通过 dmidecode 统计内存插槽数。
// 当 /proc/meminfo 打不开或 dmidecode 不可用时，会返回当前已采集到的部分指标。
func getMem() *pb.MetricGroup {
	var metrics []*pb.Metric
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return &pb.MetricGroup{
			Name:    "memory",
			Metrics: metrics,
		}
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseUint(fields[1], 10, 64)
				total := strconv.FormatUint(kb*1024, 10)
				metrics = append(metrics, &pb.Metric{
					Name:     "mem_total",
					StrValue: &total,
					Tags:     map[string]string{"unit": "byte"},
				})
			}
			break
		}
	}

	// 获取内存插槽数
	ok, output := utils.RunCmd("dmidecode", "-t", "memory")
	if !ok {
		return &pb.MetricGroup{
			Name:    "memory",
			Metrics: metrics,
		}
	}
	slots := 0
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "Size:") {
			slots += 1
		}
	}
	sockets := strconv.Itoa(slots)
	metrics = append(metrics, &pb.Metric{
		Name:     "mem_sockets",
		StrValue: &sockets,
	})

	return &pb.MetricGroup{
		Name:    "memory",
		Metrics: metrics,
	}
}
