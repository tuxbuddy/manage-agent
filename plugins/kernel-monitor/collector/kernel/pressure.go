package kernel

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/utils"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
)

// DefaultPressure 是 PSI 过滤键的默认白名单（全集）：键形态
// `<resource>.<type>.<window>`。cpu 行没有 full（内核不产出），全集
// 3+6+6=15 项；白名单自动加 ^...$ 锚点（BuildFilter 纪律）。
var DefaultPressure = []string{
	"cpu.some.avg10", "cpu.some.avg300", "cpu.some.avg_total",
	"memory.some.avg10", "memory.some.avg300", "memory.some.avg_total",
	"memory.full.avg10", "memory.full.avg300", "memory.full.avg_total",
	"io.some.avg10", "io.some.avg300", "io.some.avg_total",
	"io.full.avg10", "io.full.avg300", "io.full.avg_total",
}

// pressureResources 是采集的 PSI 资源（/proc/pressure/<resource>）。
var pressureResources = []string{"cpu", "memory", "io"}

// PressureTask 是 PSI 压力失速采集任务（manage-agent#79）。
//
// 开关语义：仅在 pressure.enabled=true 时由 Manager 注册（config.Pressure
// 注释）——默认关，序列基数增量（+15/节点）由运维按节点角色决策。
//
// 口径（华佗同源）：
//   - avg10/avg300 = 区间百分比（gauge）；
//   - avg_total = 累计失速微秒（counter；help 注明不能跨重启 rate()）；
//   - cpu 无 full 行——内核不产出，缺席不伪造 0；
//   - 文件缺失（内核 <4.20 / CONFIG_PSI=n）→ unsupported 错误进自观测。
type PressureTask struct {
	task.BaseTask
	cfg    *config.AppConfig
	filter *matcher.Filter
	// pressureDir 测试可覆写为夹具目录。
	PressureDir string
}

// NewPressureTask 创建 PSI 采集任务（调用方保证 enabled）。
func NewPressureTask(cfg *config.AppConfig) *PressureTask {
	return &PressureTask{
		BaseTask: task.BaseTask{
			Name:     "pressure",
			Interval: cfg.Pressure.Interval,
		},
		cfg:         cfg,
		filter:      cfg.BuildFilter("pressure", DefaultPressure),
		PressureDir: "/proc/pressure",
	}
}

// DoCollect 读取三个 PSI 文件并产出指标。
// 任一文件不存在时整体返回 unsupported（PSI 是内核同批编译的能力，
// 半缺不是常态；半缺时该文件键缺席、其余照常产出由单测锚定）。
func (t *PressureTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	tsNs := uint64(ts.UnixNano())
	var out []*agent.Metric
	var missing []string
	for _, res := range pressureResources {
		content, err := utils.ReadFile(filepath.Join(t.PressureDir, res))
		if err != nil {
			missing = append(missing, res)
			continue
		}
		out = append(out, t.parseResource(res, content, tsNs)...)
	}
	if len(missing) == len(pressureResources) {
		return nil, fmt.Errorf("psi unsupported: all of %v unreadable: %v",
			pressureResources, missing)
	}
	return out, nil
}

// parseResource 解析单个 PSI 文件（行形态 `some avg10=0.00 avg300=0.00 avg_total=0.00`，
// cpu 只有 some 行）。指标名 kernel_monitor.pressure.<resource>.<type>.<window>。
func (t *PressureTask) parseResource(res, content string, tsNs uint64) []*agent.Metric {
	var out []*agent.Metric
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		typ := fields[0] // some | full
		for _, f := range fields[1:] {
			key, val, ok := splitKV(f)
			if !ok {
				continue
			}
			name := "kernel_monitor.pressure." + res + "." + typ + "." + key
			if !t.filter.Allow(name[len("kernel_monitor.pressure."):]) {
				continue
			}
			v := val
			out = append(out, &agent.Metric{
				Name:     name,
				NumValue: &v,
				TsNs:     tsNs,
			})
		}
	}
	return out
}

// splitKV 解析 `avg10=1.23` 形态的键值对（旧内核若以空白分隔裸值出现，
// 无 `=` 即跳过——不猜键名，宁可缺一项也不产出错位序列）。
func splitKV(tok string) (string, float64, bool) {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return "", 0, false
	}
	v, err := strconv.ParseFloat(tok[eq+1:], 64)
	if err != nil {
		return "", 0, false
	}
	return tok[:eq], v, true
}
