package kernel

import (
	"fmt"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// adjtimex(2) status 位（linux/timex.h；本地定义以保持纯函数跨平台可测）。
const (
	// staUnsync 内核时钟未与同步源同步（设置即 unsync）。
	staUnsync = 0x40
	// staNano 纳秒精度标志：置位时 offset/jitter 以 ns 返回，否则以 µs。
	staNano = 0x2000
)

// timexFreqScale 是内核 freq/ppsfreq 字段的定点换算：返回值 = ppm × 65536
// （16 位定点，linux/timex.h「frequency offset scaled ppm」）。
const timexFreqScale = 65536.0

// TimexState 是 adjtimex(2) 读出的内核时钟状态平面（manage-agent#87）。
// 字段保存内核返回**原值**（单位口径见各字段注释，换算在 BuildTimexMetrics）。
type TimexState struct {
	// Offset 时钟偏移：STA_NANO 未置位 → µs；置位 → ns。
	Offset int64
	// Freq 频率偏移（ppm × 65536 定点）。
	Freq int64
	// Maxerror 最大误差（µs）。
	Maxerror int64
	// Esterror 估计误差（µs）。
	Esterror int64
	// Status 状态位掩码（STA_UNSYNC / STA_NANO 等，原值导出用于 sync 判定）。
	Status int32
	// Tick 每 tick 时长（µs）。
	Tick int64
	// Jitter PPS 抖动（STA_NANO 未置位 → µs；置位 → ns；内核 time/ntp.c
	// pps_fill_timex 口径）。PPS 内核消费者未启用时内核返回 0。
	Jitter int64
}

// TimexTask 是内核时钟状态采集任务（manage-agent#87）：纯 adjtimex(2)
// syscall，无外部命令依赖。
//
// 开关：timex.enabled 默认 false（未开启不注册任务、零 syscall、零序列）；
// adjtimex 失败（缺 SYS_TIME/内核不支持）→ 结构化 unsupported 错误进自观测，
// 不伪造 0。offset=0 不代表已同步——同步状态看 sync_status（STA_UNSYNC 位）。
type TimexTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// Read 测试可覆写为夹具函数；默认平台实现（Linux adjtimex(2)）。
	Read func() (TimexState, error)
}

// NewTimexTask 创建 timex 采集任务（调用方保证 enabled+interval）。
func NewTimexTask(cfg *config.AppConfig) *TimexTask {
	return &TimexTask{
		BaseTask: task.BaseTask{
			Name:     "timex",
			Interval: cfg.Timex.Interval,
		},
		cfg:  cfg,
		Read: ReadTimexState,
	}
}

// DoCollect 调 adjtimex(2) 并产出时钟状态指标。
func (t *TimexTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	if t.Read == nil {
		t.Read = ReadTimexState
	}
	state, err := t.Read()
	if err != nil {
		return nil, fmt.Errorf("timex unsupported: %w", err)
	}
	return BuildTimexMetrics(state, uint64(ts.UnixNano())), nil
}

// BuildTimexMetrics 把 adjtimex 状态转成 7 条宿主级序列（无标签，字典同批
// 维护）：offset/freq/maxerror/esterror/status(sync)/tick/jitter。
// 单位换算：offset/jitter 按 STA_NANO 选 µs/ns 口径 → 秒；freq 定点 → ppm；
// maxerror/esterror/tick µs → 秒（对齐 node_exporter timex 口径）。
func BuildTimexMetrics(state TimexState, tsNs uint64) []*agent.Metric {
	nano := state.Status&staNano != 0
	toSeconds := func(v int64) float64 {
		if nano {
			return float64(v) / 1e9
		}
		return float64(v) / 1e6
	}
	sync := 0.0
	if state.Status&staUnsync == 0 {
		sync = 1
	}
	add := func(name string, v float64) *agent.Metric {
		val := v
		return &agent.Metric{Name: name, NumValue: &val, TsNs: tsNs}
	}
	return []*agent.Metric{
		add("kernel_monitor.timex.offset_seconds", toSeconds(state.Offset)),
		add("kernel_monitor.timex.frequency_ppm", float64(state.Freq)/timexFreqScale),
		add("kernel_monitor.timex.maxerror_seconds", float64(state.Maxerror)/1e6),
		add("kernel_monitor.timex.esterror_seconds", float64(state.Esterror)/1e6),
		add("kernel_monitor.timex.sync_status", sync),
		add("kernel_monitor.timex.tick_seconds", float64(state.Tick)/1e6),
		add("kernel_monitor.timex.jitter_seconds", toSeconds(state.Jitter)),
	}
}
