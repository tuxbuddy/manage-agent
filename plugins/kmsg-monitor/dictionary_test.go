package main

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/kmsg"
)

// dictionaryPath 是采集面指标字典（manage-agent#76）在本模块内的相对路径：
// plugins/kmsg-monitor → 仓库根 docs/metrics-help.csv。
const dictionaryPath = "../../docs/metrics-help.csv"

// dictionaryHeader 是字典 CSV 的固定表头（列契约，manage-service metricMeta
// 按此消费：unit → 单位，name_zh → 显示名，description_zh → 描述，
// group_name/group_ch_name → 指标分组）。改动表头必须同步所有消费方。
var dictionaryHeader = []string{
	"metric", "category", "type", "scope", "unit", "help", "description_zh",
	"source", "reference", "name_zh", "group_name", "group_ch_name",
}

// kmsgMonitorGroup 是本插件在字典中的分组名。
const kmsgMonitorGroup = "kmsg_monitor"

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

// collectMetrics 跑一轮扫描并把缓冲指标快照出来。
func collectMetrics(t *testing.T, w *Worker) []*agent.Metric {
	t.Helper()
	w.running = true
	w.scanData()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.metrics
}

// emittedNames 用夹具数据跑通 worker 的指标出口，收集开启态会产出的指标
// 名全集（命中/抑制/溢出/覆盖度/截断/unsupported 双态）。
func emittedNames(t *testing.T) map[string]bool {
	t.Helper()
	got := map[string]bool{}

	// 正常轮（上限 1 → 有溢出；同规则两行 → 有冷却抑制；触顶 → 截断）：
	cfg := enabledCfg()
	cfg.KmsgRules.MaxEvents = 1
	cfg.KmsgRules.Cooldown = 300
	w := NewWorker(cfg)
	w.scan = fixtureScan([]string{
		kmsgLine(3599, "kernel BUG at a.c:1!"),
		kmsgLine(3599, "kernel BUG at b.c:1!"),
		kmsgLine(3599, "EXT4-fs error (device sda1): bad entry"),
	}, kmsg.Result{Opened: true, Records: 65536, Bytes: 8 << 20, Truncated: true})
	w.uptime = func() (float64, error) { return 3600, nil }
	now := time.Unix(1_700_000_000, 0)
	w.now = func() time.Time { return now }
	for _, m := range collectMetrics(t, w) {
		got[m.Name] = true
	}

	// unsupported 轮：scan_unsupported=1 + scan_error 文本。
	w2 := NewWorker(enabledCfg())
	w2.scan = fixtureScan(nil, kmsg.Result{Reason: "open /dev/kmsg: permission denied"})
	w2.uptime = func() (float64, error) { return 3600, nil }
	w2.now = func() time.Time { return now }
	for _, m := range collectMetrics(t, w2) {
		got[m.Name] = true
	}
	return got
}

// TestDictionaryCoversEmittedMetrics 是本插件指标字典的漂移门
// （manage-agent#76/#89）：
//
//   - 正向：夹具跑出的每个指标名必须在 docs/metrics-help.csv 有字典行
//     ——新增指标忘了补字典行即红；
//   - 反向：kmsg_monitor 分组的每行字典必须能被 worker 产出
//     ——指标下线忘了删字典行即红。
func TestDictionaryCoversEmittedMetrics(t *testing.T) {
	dict := loadDictionary(t, kmsgMonitorGroup)
	emitted := emittedNames(t)

	for name := range emitted {
		if !dict[name] {
			t.Errorf("emitted metric %q is missing from docs/metrics-help.csv (dictionary drift)", name)
		}
	}
	for name := range dict {
		if !emitted[name] {
			t.Errorf("dictionary row %q is never emitted by the worker (stale row?)", name)
		}
	}
	if len(dict) == 0 {
		t.Fatalf("no %s rows in dictionary", kmsgMonitorGroup)
	}
}
