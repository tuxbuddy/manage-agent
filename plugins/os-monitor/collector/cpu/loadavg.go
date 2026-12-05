package cpu

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/collector/task"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/config"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/utils"
)

// LoadAvgTask 负载平均值收集器
type LoadAvgTask struct {
	task.BaseTask
	cfg *config.AppConfig
}

// NewLoadAvgTask 创建负载平均值收集器实例
func NewLoadAvgTask(cfg *config.AppConfig) *LoadAvgTask {
	return &LoadAvgTask{
		BaseTask: task.BaseTask{
			Name:        "load_avg",
			Interval:    cfg.Cpu.LoadAvg.Interval,
			LastRunTime: time.Time{},
		},
		cfg: cfg,
	}
}

// DoCollect 收集负载平均值数据
func (l *LoadAvgTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	loadAvg, err := l.getLoadAvg()
	if err != nil {
		return nil, err
	}

	return loadAvg.ToMetrics(ts.UnixNano()), nil
}

// getLoadAvg 从/proc/loadavg读取负载平均值
func (l *LoadAvgTask) getLoadAvg() (*LoadAvg, error) {
	content, err := utils.ReadFile("/proc/loadavg")
	if err != nil {
		return nil, err
	}

	parts := strings.Fields(content)
	if len(parts) < 3 {
		return nil, fmt.Errorf("invalid loadavg format")
	}

	loadAvg := &LoadAvg{}
	loadAvg.OneMin, _ = strconv.ParseFloat(parts[0], 64)
	loadAvg.FiveMin, _ = strconv.ParseFloat(parts[1], 64)
	loadAvg.FifteenMin, _ = strconv.ParseFloat(parts[2], 64)

	return loadAvg, nil
}

// LoadAvg 负载平均值结构
type LoadAvg struct {
	OneMin     float64
	FiveMin    float64
	FifteenMin float64
}

// ToMetrics 将 LoadAvg 转换为 agent.Metric 列表，
// 对应 1 分钟、5 分钟、15 分钟三个统计窗口（通过 tag period 区分）。
func (l *LoadAvg) ToMetrics(ts int64) []*agent.Metric {
	return []*agent.Metric{
		{
			Name:     "cpu_load",
			NumValue: &l.OneMin,
			TsNs:     uint64(ts),
			Tags: map[string]string{
				"period": "1",
			},
		},
		{
			Name:     "cpu_load",
			NumValue: &l.FiveMin,
			TsNs:     uint64(ts),
			Tags: map[string]string{
				"period": "5",
			},
		},
		{
			Name:     "cpu_load",
			NumValue: &l.FifteenMin,
			TsNs:     uint64(ts),
			Tags: map[string]string{
				"period": "15",
			},
		},
	}
}
