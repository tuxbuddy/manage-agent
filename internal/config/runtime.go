package config

import (
	"sync/atomic"
	"time"
)

// Runtime 持有「可热生效」配置项的当前生效值。
//
// 为什么单独一份进程级状态：心跳上报器是**每个连接代际新建**的（重连就会
// 重建），而配置是进程级的。把心跳间隔放在 Runtime（原子变量）里，热生效
// 的值才能跨重连存活；否则新代际会退回启动时的旧间隔。
type Runtime struct {
	heartbeatIntervalSec atomic.Int64
}

// NewRuntime 用初始配置填充运行时状态。
func NewRuntime(cfg *Config) *Runtime {
	r := &Runtime{}
	r.SetHeartbeatIntervalSec(cfg.HeartbeatInterval)
	return r
}

// HeartbeatInterval 返回当前生效的心跳间隔。
func (r *Runtime) HeartbeatInterval() time.Duration {
	return time.Duration(r.heartbeatIntervalSec.Load()) * time.Second
}

// SetHeartbeatIntervalSec 热更新心跳间隔（秒）。
func (r *Runtime) SetHeartbeatIntervalSec(sec int) {
	r.heartbeatIntervalSec.Store(int64(sec))
}
