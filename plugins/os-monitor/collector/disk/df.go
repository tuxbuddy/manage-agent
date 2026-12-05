package disk

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/collector/task"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/config"
)

// DfTask 磁盘使用率采集任务
type DfTask struct {
	task.BaseTask
	cfg *config.AppConfig
}

// NewDfTask 创建磁盘使用率采集任务
func NewDfTask(cfg *config.AppConfig) *DfTask {
	return &DfTask{
		BaseTask: task.BaseTask{
			Name:        "disk_df",
			Interval:    cfg.Disk.Usage.Interval,
			LastRunTime: time.Time{},
		},
		cfg: cfg,
	}
}

// DoCollect 收集磁盘使用率数据
func (d *DfTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	cmd := exec.Command("df", "-P", "-B", "1")
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("failed to execute df command: %v", err)
	}

	return d.parseDfOutput(string(output), ts.UnixNano())
}

// parseDfOutput 解析df命令输出
func (d *DfTask) parseDfOutput(output string, ts int64) ([]*agent.Metric, error) {
	var metrics []*agent.Metric

	lines := strings.Split(output, "\n")
	for i, line := range lines {
		// 跳过标题行和空行
		if i == 0 || line == "" {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) < 6 {
			continue
		}

		// 跳过特殊文件系统
		filesystem := parts[0]
		if strings.HasPrefix(filesystem, "/dev/loop") ||
			strings.HasPrefix(filesystem, "tmpfs") ||
			strings.HasPrefix(filesystem, "udev") ||
			strings.HasPrefix(filesystem, "devtmpfs") {
			continue
		}

		totalBlocks, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			continue
		}
		usedBlocks, err := strconv.ParseUint(parts[2], 10, 64)
		if err != nil {
			continue
		}

		usage := 0.0
		if totalBlocks > 0 {
			usage = float64(usedBlocks) / float64(totalBlocks) * 100.0
		}

		tags := map[string]string{
			"name": filesystem,
		}

		metrics = append(metrics,
			&agent.Metric{Name: "disk_usage", NumValue: &usage, TsNs: uint64(ts), Tags: tags},
		)
	}

	if len(metrics) == 0 {
		return nil, fmt.Errorf("no valid disk information found")
	}

	return metrics, nil
}
