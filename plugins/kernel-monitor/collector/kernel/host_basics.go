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
)

// HostBasicsTask 是宿主基础计数采集任务（manage-agent#93）：全系统 FD /
// 熵池 / taint / 进程计数 / pid 上限——node_exporter filefd+entropy+tainted+
// processes+stat 与 npd SystemStatsMonitor 的一等公民面，本仓此前缺失。
//
// 开关：host_basics.enabled 默认 false（未开启不注册任务、零读文件、零序列）；
// 开启后常量 9 条宿主级序列（无高基数标签）。缺文件（老内核/容器/受限环境）
// → 逐项缺席不伪造 0；全部缺席 → 结构化 unsupported。
//
// 口径：/proc/sys/fs/file-nr 三列为 allocated/free/max——files_allocated 取
// 第 1 列，files_max 优先取 /proc/sys/fs/file-max（file-nr 第 3 列回落）；
// forks_total 对齐 node_exporter processes forks 口径 = /proc/stat 的
// processes 行（自启动累计 fork 次数，rate() 即 fork 速率）；tainted 为内核
// 位掩码原值（0=干净，位含义见内核 Documentation/admin-guide/sysctl/kernel.rst）。
type HostBasicsTask struct {
	task.BaseTask
	cfg *config.AppConfig
	// 三个数据源路径测试可覆写为夹具。
	ProcStatPath string // 默认 /proc/stat
	SysFsDir     string // 默认 /proc/sys/fs
	SysKernelDir string // 默认 /proc/sys/kernel
}

// NewHostBasicsTask 创建 host_basics 采集任务（调用方保证 enabled+interval）。
func NewHostBasicsTask(cfg *config.AppConfig) *HostBasicsTask {
	return &HostBasicsTask{
		BaseTask: task.BaseTask{
			Name:     "host_basics",
			Interval: cfg.HostBasics.Interval,
		},
		cfg:          cfg,
		ProcStatPath: "/proc/stat",
		SysFsDir:     "/proc/sys/fs",
		SysKernelDir: "/proc/sys/kernel",
	}
}

// DoCollect 逐项读取 procfs/sysctl 小文件并产出指标：逐项缺席不伪造 0，
// 全部缺席 → unsupported。
func (t *HostBasicsTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	tsNs := uint64(ts.UnixNano())
	var out []*agent.Metric
	var missing []string
	add := func(name string, v float64) {
		out = append(out, &agent.Metric{
			Name: "kernel_monitor.host_basics." + name, NumValue: &v, TsNs: tsNs,
		})
	}
	addMissing := func(item, errText string) {
		missing = append(missing, fmt.Sprintf("%s: %s", item, errText))
	}

	// file-nr：allocated / free / max 三列。
	if raw, err := utils.ReadFile(filepath.Join(t.SysFsDir, "file-nr")); err != nil {
		addMissing("file-nr", err.Error())
	} else if allocated, maxFallback, ok := parseFileNR(raw); !ok {
		addMissing("file-nr", "malformed content")
	} else {
		add("files_allocated", float64(allocated))
		// files_max 优先 file-max；缺 file-max 时用 file-nr 第 3 列回落。
		if rawMax, err := utils.ReadFile(filepath.Join(t.SysFsDir, "file-max")); err == nil {
			if v, err := parseSysctlUint(rawMax); err == nil {
				add("files_max", float64(v))
			} else {
				addMissing("file-max", err.Error())
			}
		} else if maxFallback > 0 {
			add("files_max", float64(maxFallback))
		} else {
			addMissing("file-max", err.Error())
		}
	}

	// 熵池。
	for _, item := range []struct{ field, file string }{
		{"entropy_avail_bits", "random/entropy_avail"},
		{"entropy_pool_size_bits", "random/poolsize"},
	} {
		if raw, err := utils.ReadFile(filepath.Join(t.SysKernelDir, item.file)); err != nil {
			addMissing(item.file, err.Error())
		} else if v, err := parseSysctlUint(raw); err != nil {
			addMissing(item.file, err.Error())
		} else {
			add(item.field, float64(v))
		}
	}

	// taint 位掩码。
	if raw, err := utils.ReadFile(filepath.Join(t.SysKernelDir, "tainted")); err != nil {
		addMissing("tainted", err.Error())
	} else if v, err := parseSysctlUint(raw); err != nil {
		addMissing("tainted", err.Error())
	} else {
		add("tainted", float64(v))
	}

	// /proc/stat：procs_running / procs_blocked / forks(processes 行)。
	if raw, err := utils.ReadFile(t.ProcStatPath); err != nil {
		addMissing("stat", err.Error())
	} else {
		counts := parseProcStatCounts(raw)
		if v, ok := counts["procs_running"]; ok {
			add("procs_running", float64(v))
		} else {
			addMissing("stat.procs_running", "field absent")
		}
		if v, ok := counts["procs_blocked"]; ok {
			add("procs_blocked", float64(v))
		} else {
			addMissing("stat.procs_blocked", "field absent")
		}
		if v, ok := counts["processes"]; ok {
			add("forks_total", float64(v))
		} else {
			addMissing("stat.processes", "field absent")
		}
	}

	// pid 上限。
	if raw, err := utils.ReadFile(filepath.Join(t.SysKernelDir, "pid_max")); err != nil {
		addMissing("pid_max", err.Error())
	} else if v, err := parseSysctlUint(raw); err != nil {
		addMissing("pid_max", err.Error())
	} else {
		add("pid_max", float64(v))
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("host_basics unsupported: all sources unreadable: %v", missing)
	}
	return out, nil
}

// parseFileNR 解析 /proc/sys/fs/file-nr（三列：allocated free max）；
// 返回 allocated 与第 3 列（file-max 回落用）。
func parseFileNR(content string) (uint64, uint64, bool) {
	fields := strings.Fields(content)
	if len(fields) == 0 {
		return 0, 0, false
	}
	v, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0, 0, false
	}
	max := uint64(0)
	if len(fields) >= 3 {
		if m, err := strconv.ParseUint(fields[2], 10, 64); err == nil {
			max = m
		}
	}
	return v, max, true
}

// parseSysctlUint 解析 sysctl 小文件的十进制整数（容忍空白/换行）。
func parseSysctlUint(content string) (uint64, error) {
	return strconv.ParseUint(strings.TrimSpace(content), 10, 64)
}

// parseProcStatCounts 解析 /proc/stat 的标量计数行（procs_running /
// procs_blocked / ctxt / processes），其余行（cpu 累计、intr、软中断、
// 历来 CPU 汇总）跳过——本 collector 只取标量。
func parseProcStatCounts(content string) map[string]uint64 {
	res := map[string]uint64{}
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		res[fields[0]] = v
	}
	return res
}
