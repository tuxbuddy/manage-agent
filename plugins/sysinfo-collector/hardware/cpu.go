package hardware

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/utils"
)

// getCPU 通过 lscpu 采集 CPU 架构、套接口、核心、型号、各级 cache 等信息，
// 并补充从 /proc/cpuinfo 读取的平均 CPU 主频。
func getCPU() *pb.MetricGroup {
	ok, output := utils.RunCmd("lscpu")
	var metrics []*pb.Metric
	if !ok {
		return &pb.MetricGroup{Name: "cpu", Metrics: metrics}
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, "Architecture:") {
			metrics = append(metrics, genMetric("arch", line))
		} else if strings.HasPrefix(line, "CPU(s):") {
			metrics = append(metrics, genMetric("cpus", line))
		} else if strings.HasPrefix(line, "Thread(s) per core:") {
			metrics = append(metrics, genMetric("threads_per_core", line))
		} else if strings.HasPrefix(line, "Core(s) per socket:") {
			metrics = append(metrics, genMetric("core_per_socket", line))
		} else if strings.HasPrefix(line, "Vendor ID:") {
			metrics = append(metrics, genMetric("vendor", line))
		} else if strings.HasPrefix(line, "Socket(s):") {
			metrics = append(metrics, genMetric("sockets", line))
		} else if strings.HasPrefix(line, "NUMA node(s):") {
			metrics = append(metrics, genMetric("numa_nodes", line))
		} else if strings.HasPrefix(line, "CPU family:") {
			metrics = append(metrics, genMetric("family", line))
		} else if strings.HasPrefix(line, "Model name:") {
			metrics = append(metrics, genMetric("model", line))
		} else if strings.HasPrefix(line, "Virtualization type:") {
			metrics = append(metrics, genMetric("virtualization", line))
		} else if strings.HasPrefix(line, "L1d cache:") {
			metrics = append(metrics, genMetric("l1d_cache", line))
		} else if strings.HasPrefix(line, "L1i cache:") {
			metrics = append(metrics, genMetric("l1i_cache", line))
		} else if strings.HasPrefix(line, "L2 cache:") {
			metrics = append(metrics, genMetric("l2_cache", line))
		} else if strings.HasPrefix(line, "L3 cache:") {
			metrics = append(metrics, genMetric("l3_cache", line))
		}
	}

	cpuMhz := getCpuByProc()
	if cpuMhz != nil {
		metrics = append(metrics, cpuMhz)
	}

	return &pb.MetricGroup{
		Name:    "cpu",
		Metrics: metrics,
	}
}

// genMetric 从形如 "key: value" 的一行中提取出 value，按 name 包装为字符串类型的 Metric。
// 调用方需保证 line 中含有 ": "分隔符，否则会 panic。
func genMetric(name string, line string) *pb.Metric {
	val := strings.TrimSpace(strings.Split(line, ": ")[1])
	return &pb.Metric{
		Name:     name,
		StrValue: &val,
	}
}

// getCpuByProc 遭历 /proc/cpuinfo 的 "cpu MHz" 行，对所有逻辑核主频取平均值。
// 读取失败或未找到任何 cpu MHz 行时返回一个空的 Metric。
func getCpuByProc() *pb.Metric {
	file, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return &pb.Metric{}
	}
	defer file.Close()

	var totalMhz float64
	var count int
	scanner := bufio.NewScanner(file)
	for scanner.Scan() { //商业版遍历所有cpu
		line := scanner.Text()
		if strings.HasPrefix(line, "cpu MHz") {
			parts := strings.Split(line, ":")
			if len(parts) == 2 {
				mhzStr := strings.TrimSpace(parts[1])
				var mhz float64
				_, err := fmt.Sscanf(mhzStr, "%f", &mhz)
				if err == nil {
					totalMhz += mhz
					count++
				}
			}
		}
	}
	if count == 0 {
		return &pb.Metric{}
	}
	avgMhz := totalMhz / float64(count)
	avgMhzStr := fmt.Sprintf("%.3f", avgMhz)
	return &pb.Metric{
		Name:     "mhz",
		StrValue: &avgMhzStr,
	}
}
