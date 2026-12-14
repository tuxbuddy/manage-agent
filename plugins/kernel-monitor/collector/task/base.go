package task

import (
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// ITask 采集任务接口（与 os-monitor 同构：插件独立进程，各自携带调度语义）。
type ITask interface {
	IsTrigger(ts time.Time) bool
	DoCollect(ts time.Time) ([]*agent.Metric, error)
	UpdateLastRunTime(ts time.Time)
	GetName() string
}

// BaseTask 任务基类，子类通过嵌入 BaseTask 获得调度语义
type BaseTask struct {
	Name        string
	Interval    int
	LastRunTime time.Time
}

// IsTrigger 判断是否到达触发时间
// Interval 单位为秒，LastRunTime 和 now 均为纳秒时间戳
func (t *BaseTask) IsTrigger(now time.Time) bool {
	return t.Interval > 0 && now.Sub(t.LastRunTime).Seconds() >= float64(t.Interval)
}

// UpdateLastRunTime 将上次执行时间更新为 ts，用于驱动 IsTrigger 的下一次判定。
func (t *BaseTask) UpdateLastRunTime(ts time.Time) {
	t.LastRunTime = ts
}

// GetName 返回任务名称，主要用于日志展示与问题排查。
func (t *BaseTask) GetName() string {
	return t.Name
}
