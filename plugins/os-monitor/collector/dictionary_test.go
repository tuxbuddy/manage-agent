package collector

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/container"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/cpu"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/disk"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/memory"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/net"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// dictionaryPath 是采集面指标字典（manage-agent#76）在本模块内的相对路径：
// plugins/os-monitor/collector → 仓库根 docs/metrics-help.csv。
const dictionaryPath = "../../../docs/metrics-help.csv"

// dictionaryHeader 是字典 CSV 的固定表头（列契约，manage-service metricMeta
// 按此消费：unit → 单位，name_zh → 显示名，description_zh → 描述，
// group_name/group_ch_name → 指标分组）。改动表头必须同步所有消费方。
var dictionaryHeader = []string{
	"metric", "category", "type", "scope", "unit", "help", "description_zh",
	"source", "reference", "name_zh", "group_name", "group_ch_name",
}

// loadDictionary 读取字典 CSV，校验表头/必填列/无重复，并返回指定 group
// 下的指标名集合。
func loadDictionary(t *testing.T, group string) map[string]bool {
	t.Helper()
	f, err := os.Open(filepath.FromSlash(dictionaryPath))
	if err != nil {
		t.Fatalf("open dictionary %s: %v", dictionaryPath, err)
	}
	defer f.Close()

	r := csv.NewReader(f)
	rows, err := r.ReadAll()
	if err != nil {
		t.Fatalf("parse dictionary csv: %v", err)
	}
	if len(rows) == 0 {
		t.Fatalf("dictionary csv is empty")
	}
	for i, want := range dictionaryHeader {
		if i >= len(rows[0]) || rows[0][i] != want {
			t.Fatalf("dictionary header mismatch at col %d: got %q, want %q", i, rows[0][i], want)
		}
	}

	idx := map[string]int{}
	for i, h := range rows[0] {
		idx[h] = i
	}
	set := map[string]bool{}
	for lineNo, row := range rows[1:] {
		if len(row) != len(dictionaryHeader) {
			t.Fatalf("line %d: got %d cols, want %d", lineNo+2, len(row), len(dictionaryHeader))
		}
		metric := row[idx["metric"]]
		if metric == "" {
			t.Fatalf("line %d: empty metric name", lineNo+2)
		}
		// 必填列：单位/类型/中文名/描述/分组缺失都会让 metricMeta 回填出脏数据
		for _, col := range []string{"category", "type", "scope", "unit", "help", "description_zh", "name_zh", "group_name", "group_ch_name"} {
			if row[idx[col]] == "" {
				t.Errorf("metric %q: required column %q is empty", metric, col)
			}
		}
		if row[idx["group_name"]] != group {
			continue
		}
		if set[metric] {
			t.Errorf("duplicate dictionary row for metric %q", metric)
		}
		set[metric] = true
	}
	return set
}

// emittedNames 用夹具数据跑通全部采集器的纯函数出口，收集会产出的指标名。
// 覆盖面 = 字典正向对账（每个采集器产出的名字必须在字典里有行）。
func emittedNames(t *testing.T) map[string]bool {
	t.Helper()
	got := map[string]bool{}
	add := func(metrics []*agent.Metric) {
		for _, m := range metrics {
			if m.Name == "" {
				t.Errorf("collector emitted metric with empty name")
			}
			got[m.Name] = true
		}
	}

	// load_avg：1/5/15 分钟三个窗口，指标名同为 cpu_load
	la := &cpu.LoadAvg{OneMin: 1.0, FiveMin: 0.5, FifteenMin: 0.25}
	add(la.ToMetrics(1_000_000_000))

	// cpu_usage：两次 /proc/stat 采样夹具
	prev := &cpu.CpuStats{
		User: 1000, Nice: 10, System: 200, Idle: 8000, IOWait: 100,
		IRQ: 5, SoftIRQ: 15, Steal: 0, Guest: 0, GuestNice: 0,
	}
	cur := &cpu.CpuStats{
		User: 1500, Nice: 10, System: 250, Idle: 8400, IOWait: 150,
		IRQ: 5, SoftIRQ: 20, Steal: 0, Guest: 0, GuestNice: 0,
	}
	metrics, err := cpu.UsageMetrics(prev, cur, 1_000_000_000)
	if err != nil {
		t.Fatalf("UsageMetrics: %v", err)
	}
	add(metrics)

	// mem_info：/proc/meminfo 关键字段夹具
	mi := &memory.MemInfoTask{}
	add(mi.ToMetrics(map[string]uint64{
		"MemTotal": 16_000_000, "MemFree": 4_000_000, "MemAvailable": 8_000_000,
	}, 1_000_000_000))

	// disk_df：df 输出夹具
	df := &disk.DfTask{}
	dfMetrics, err := df.ParseDfOutput(
		"Filesystem        1B-blocks       Used  Available Capacity Mounted on\n"+
			"/dev/sda1        1000000000  500000000  500000000      50% /\n", 1_000_000_000)
	if err != nil {
		t.Fatalf("ParseDfOutput: %v", err)
	}
	add(dfMetrics)

	// disk_io_util：diskstats 两次采样夹具
	ioLast := &disk.IoCount{
		ReadCompleted: 100, WriteCompleted: 100,
		SectorsRead: 1000, SectorsWritten: 1000,
		TimeSpentRead: 50, TimeSpentWriting: 50, TimeSpendIo: 500,
	}
	ioCur := &disk.IoCount{
		ReadCompleted: 150, WriteCompleted: 150,
		SectorsRead: 1500, SectorsWritten: 1500,
		TimeSpentRead: 100, TimeSpentWriting: 100, TimeSpendIo: 1000,
	}
	add(disk.CalcIoUtilMetrics("sda", ioLast, ioCur, 1.0, 1_000_000_000))

	// disk_fs_health（#88，默认关——开启后产出的名字全集须在字典在册）：
	// mountinfo 夹具 + 夹具 statfs，覆盖可写/只读挂载（fs_readonly 双值、
	// inode 两指标），并构造截断夹具覆盖 fs_mounts_truncated。
	fsEntries := disk.ParseMountinfo(
		"22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n" +
			"96 22 8:2 /boot /boot ro - ext4 /dev/sda2 ro\n")
	fsMetrics := disk.BuildFsHealthMetrics(
		fsEntries,
		func(mp string) (disk.FsStat, error) {
			if mp == "/" {
				return disk.FsStat{Files: 1000, Ffree: 250}, nil
			}
			if mp == "/boot" {
				return disk.FsStat{Files: 100, Ffree: 50}, nil
			}
			return disk.FsStat{}, fmt.Errorf("no such mount")
		},
		1, // 上限 1：候选 2 条 → 截断 1，覆盖 fs_mounts_truncated
		1_000_000_000)
	add(fsMetrics)

	// net_flow：两次网卡统计采样夹具
	flowLast := map[string]*net.NetStats{
		"eth0": {RxBytes: 1000, TxBytes: 2000, RxPackets: 10, TxPackets: 20, RxDropped: 1, TxDropped: 2},
	}
	flowCur := map[string]*net.NetStats{
		"eth0": {RxBytes: 3000, TxBytes: 5000, RxPackets: 30, TxPackets: 60, RxDropped: 3, TxDropped: 5},
	}
	flowMetrics, err := net.BuildFlowMetrics(flowLast, flowCur, 1_000_000_000)
	if err != nil {
		t.Fatalf("BuildFlowMetrics: %v", err)
	}
	add(flowMetrics)

	// 容器维度指标（#69）：发射名集合由 container.MetricDictionary 锁定、
	// 由其 task_test 对账发射路径；这里并入字典双向对账（新增容器指标
	// 必须同时进 MetricDictionary 与 docs/metrics-help.csv）。
	for _, name := range container.MetricDictionary {
		got[name] = true
	}

	// 采集器自观测三件套（#75，Manager.Collect 恒产出；名字集中定义在 manager.go）
	got[MetricCollectorDuration] = true
	got[MetricCollectorSuccess] = true
	got[MetricCollectorError] = true

	return got
}

// TestDictionaryCoversEmittedMetrics 是指标字典的漂移门
//（manage-agent#76）：
//
//   - 正向：夹具跑出的每个指标名必须在 docs/metrics-help.csv 有字典行
//     ——新增指标忘了补字典行即红；
//   - 反向：os_monitor 分组的每行字典必须能被某个采集器产出
//     ——指标下线忘了删字典行即红。
//
// 采集器侧的 include/exclude 过滤只裁剪线上样本，不改变「可能产出的名字」
// 全集，因此字典对账以全集为准。
func TestDictionaryCoversEmittedMetrics(t *testing.T) {
	dict := loadDictionary(t, "os_monitor")
	emitted := emittedNames(t)

	for name := range emitted {
		if !dict[name] {
			t.Errorf("emitted metric %q is missing from docs/metrics-help.csv (dictionary drift)", name)
		}
	}
	for name := range dict {
		if !emitted[name] {
			t.Errorf("dictionary row %q is never emitted by any collector (stale row?)", name)
		}
	}
	if len(dict) == 0 {
		t.Fatalf("no os_monitor rows in dictionary")
	}
}
