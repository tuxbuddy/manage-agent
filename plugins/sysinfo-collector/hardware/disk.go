package hardware

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"syscall"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
)

// getDisk 读取 /proc/mounts 并对每个挂载点调用 statfs 系统调用，
// 收集 device、文件系统类型、总容量、已用、剩余空间，最多采集前 100 个挂载点。
func getDisk() *pb.MetricGroup {
	f, err := os.Open("/proc/mounts")
	var metrics []*pb.Metric
	if err != nil {
		return &pb.MetricGroup{
			Name:    "disk",
			Metrics: metrics,
		}
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	//最多取100个挂载点
	count := 0
	for sc.Scan() {
		// /proc/mounts 格式：device mountpoint fstype options 0 0
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		device := fields[0]
		mountPoint := fields[1]
		fstype := fields[2]

		var st syscall.Statfs_t
		if err := syscall.Statfs(mountPoint, &st); err != nil || st.Blocks == 0 {
			continue
		}

		total := st.Blocks * uint64(st.Bsize)
		free := st.Bavail * uint64(st.Bsize)
		used := total - free

		metrics = append(metrics, &pb.Metric{
			Name:     "mount_point",
			StrValue: &mountPoint,
			Tags: map[string]string{
				"filesystem": fstype,
				"total":      strconv.FormatUint(total, 10),
				"used":       strconv.FormatUint(used, 10),
				"available":  strconv.FormatUint(free, 10),
				"device":     device,
			},
		})
		count++
		if count >= 100 {
			break
		}
	}
	return &pb.MetricGroup{Name: "disk", Metrics: metrics}
}
