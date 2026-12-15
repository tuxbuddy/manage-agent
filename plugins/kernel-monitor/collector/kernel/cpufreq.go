package kernel

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// CpufreqTask 是 CPU 调频状态采集任务（manage-agent#91）：
// /sys/devices/system/cpu/cpu*/cpufreq/ 的 scaling_cur_freq / scaling_max_freq /
// scaling_governor。
//
// 开关：cpufreq.enabled 默认 false（未开启不注册任务、零读 sysfs、零序列）；
// 开启后 CPU 数 × 2~3 条序列（cpu 标签有界）。VM/容器/无调频驱动环境没有
// cpufreq 目录 → 结构化 unsupported；离线 CPU 缺文件 → 跳过不伪造 0。
//
// 口径：sysfs 频率值单位为 kHz，指标按 node_exporter cpufreq 口径换算为 Hz
// （×1000）；governor 为文本值指标（StrValue），出现即该 CPU 当前 governor。
type CpufreqTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// SysCpuDir 测试可覆写为夹具目录（默认 /sys/devices/system/cpu）。
	SysCpuDir string
}

// NewCpufreqTask 创建 cpufreq 采集任务（调用方保证 enabled+interval）。
func NewCpufreqTask(cfg *config.AppConfig) *CpufreqTask {
	return &CpufreqTask{
		BaseTask: task.BaseTask{
			Name:     "cpufreq",
			Interval: cfg.Cpufreq.Interval,
		},
		cfg:       cfg,
		SysCpuDir: "/sys/devices/system/cpu",
	}
}

// DoCollect 遍历 cpu*/cpufreq 并产出频率/governor 指标。
func (t *CpufreqTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	entries, err := os.ReadDir(t.SysCpuDir)
	if err != nil {
		return nil, fmt.Errorf("cpufreq unsupported: %s: %w", t.SysCpuDir, err)
	}
	tsNs := uint64(ts.UnixNano())
	var out []*agent.Metric
	// cpu 目录按序遍历，产出稳定（cpuN 标签有界 = CPU 数）。
	var ids []int
	for _, e := range entries {
		if id, ok := parseCPUName(e.Name()); ok {
			ids = append(ids, id)
		}
	}
	sort.Ints(ids)
	for _, id := range ids {
		dir := filepath.Join(t.SysCpuDir, fmt.Sprintf("cpu%d", id), "cpufreq")
		cpu := fmt.Sprintf("%d", id)
		if v, ok := readSysUint(filepath.Join(dir, "scaling_cur_freq")); ok {
			val := float64(v) * 1000 // sysfs kHz → Hz
			out = append(out, &agent.Metric{
				Name: "kernel_monitor.cpufreq.scaling_frequency_hz", NumValue: &val,
				TsNs: tsNs, Tags: map[string]string{"cpu": cpu},
			})
		}
		if v, ok := readSysUint(filepath.Join(dir, "scaling_max_freq")); ok {
			val := float64(v) * 1000 // sysfs kHz → Hz
			out = append(out, &agent.Metric{
				Name: "kernel_monitor.cpufreq.scaling_frequency_max_hz", NumValue: &val,
				TsNs: tsNs, Tags: map[string]string{"cpu": cpu},
			})
		}
		if raw, err := os.ReadFile(filepath.Join(dir, "scaling_governor")); err == nil {
			gov := strings.TrimSpace(string(raw))
			if gov != "" {
				out = append(out, &agent.Metric{
					Name: "kernel_monitor.cpufreq.scaling_governor", StrValue: &gov,
					TsNs: tsNs, Tags: map[string]string{"cpu": cpu},
				})
			}
		}
	}
	if len(out) == 0 {
		// 整体无 cpufreq（VM/容器/无调频驱动/全部 CPU 离线）→ unsupported，
		// 不报错刷屏也不伪造。
		return nil, fmt.Errorf("cpufreq unsupported: no cpu*/cpufreq readable under %s", t.SysCpuDir)
	}
	return out, nil
}

// parseCPUName 解析 sysfs 目录名 cpuN（过滤 intel_pstate 等非 CPU 目录）。
func parseCPUName(name string) (int, bool) {
	if !strings.HasPrefix(name, "cpu") {
		return 0, false
	}
	id, err := strconv.Atoi(strings.TrimPrefix(name, "cpu"))
	if err != nil || id < 0 {
		return 0, false
	}
	return id, true
}

// readSysUint 读取 sysfs 数值文件（kHz 等整数；缺失/非数值 → ok=false 跳过，
// 离线 CPU 的 cpufreq 目录本身不存在）。
func readSysUint(path string) (uint64, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
