package memory

import (
	"strconv"
	"strings"
	"time"

	"gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/collector/task"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/config"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/utils"
)

// MemInfoTask 内存信息采集任务
type MemInfoTask struct {
	task.BaseTask
	cfg *config.AppConfig
}

// NewMemInfoTask 创建内存信息采集任务
func NewMemInfoTask(cfg *config.AppConfig) *MemInfoTask {
	return &MemInfoTask{
		BaseTask: task.BaseTask{
			Name:        "mem_info",
			Interval:    cfg.Mem.Usage.Interval,
			LastRunTime: time.Time{},
		},
		cfg: cfg,
	}
}

// DoCollect 收集内存信息数据
func (m *MemInfoTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	memInfo, err := m.getMemInfo()
	if err != nil {
		return nil, err
	}

	return m.toMetrics(memInfo, ts.UnixNano()), nil
}

// getMemInfo 从/proc/meminfo读取内存信息
func (m *MemInfoTask) getMemInfo() (map[string]uint64, error) {
	content, err := utils.ReadFile("/proc/meminfo")
	if err != nil {
		return nil, err
	}

	memInfo := make(map[string]uint64)
	for _, line := range strings.Split(content, "\n") {
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		key := strings.TrimSuffix(parts[0], ":")
		value, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			continue
		}
		memInfo[key] = value
	}
	return memInfo, nil
}

// toMetrics 将内存信息转换为Metric
func (m *MemInfoTask) toMetrics(memInfo map[string]uint64, ts int64) []*agent.Metric {
	var metrics []*agent.Metric

	// 物理内存
	totalMem := memInfo["MemTotal"]
	freeMem := memInfo["MemFree"]
	availableMem := memInfo["MemAvailable"]

	if totalMem > 0 {
		memUsedInKb := float64(totalMem - freeMem)
		memUsedAppInKb := float64(totalMem - availableMem)
		metrics = append(metrics,
			&agent.Metric{
				Name:     "mem_used",
				NumValue: &memUsedInKb,
				TsNs:     uint64(ts),
			},
			&agent.Metric{Name: "mem_used_app", NumValue: &memUsedAppInKb, TsNs: uint64(ts)},
		)
	}

	return metrics
}
