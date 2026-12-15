package overhead

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// dictionaryPath：plugins/ebpf-sensor/internal/overhead → 仓根 docs/metrics-help.csv。
const dictionaryPath = "../../../../docs/metrics-help.csv"

// dictionaryHeader 与 os-monitor/kernel-monitor 的字典漂移门同表头。
var dictionaryHeader = []string{
	"metric", "category", "type", "scope", "unit", "help", "description_zh",
	"source", "reference", "name_zh", "group_name", "group_ch_name",
}

func loadOverheadDictionary(t *testing.T) map[string]bool {
	t.Helper()
	f, err := os.Open(filepath.FromSlash(dictionaryPath))
	if err != nil {
		t.Fatalf("open dictionary %s: %v", dictionaryPath, err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatalf("parse dictionary csv: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("dictionary csv is empty")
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
		if row[idx["group_name"]] != "ebpf_sensor" {
			continue
		}
		if set[metric] {
			t.Errorf("duplicate dictionary row for metric %q", metric)
		}
		set[metric] = true
	}
	return set
}

// allMetricsFixtureRecord 用 fixture 观测跑通 buildRecord，覆盖全部 7 个
// 字典指标（#83 验收：字典行 + 漂移门）。
func allMetricsFixtureRecord() map[string]any {
	t0 := time.Unix(1700000000, 0)
	prev := observation{
		Proc: procObs{RSSBytes: u64(1), UtimeTicks: u64(10), StimeTicks: u64(1)},
		Probes: []probeObs{{
			Probe:    "sched_runqlat",
			Programs: []progObs{{Name: "tp_switch", RunTimeNs: u64(100), RunCnt: u64(1)}},
			Maps:     []mapObs{{Name: "runq_hist", MemlockBytes: u64(100)}},
		}},
	}
	cur := observation{
		Proc: procObs{RSSBytes: u64(2048), UtimeTicks: u64(20), StimeTicks: u64(2)},
		Probes: []probeObs{{
			Probe:    "sched_runqlat",
			Programs: []progObs{{Name: "tp_switch", RunTimeNs: u64(150), RunCnt: u64(3)}},
			Maps:     []mapObs{{Name: "runq_hist", MemlockBytes: u64(200)}},
		}},
	}
	return buildRecord(prev, cur, t0, t0.Add(30*time.Second), 30*time.Second,
		&bpfStatsState{Available: true, Enabled: true, Source: "BPF_ENABLE_STATS"},
		budgetSnapshot{Available: true, Limit: 32 << 20, Used: 1000, PerProbe: map[string]int64{"sched_runqlat": 256}},
		map[string]map[string]int64{"sched_runqlat": {"runq_hist": 256}})
}

// TestDictionaryCoversOverheadMetrics 是指标字典漂移门（#83）：
//   - 正向：buildRecord 产出的每个指标名必须在 docs/metrics-help.csv 有行；
//   - 反向：ebpf_sensor 分组每行字典必须对应真实会产出的指标（MetricDictionary）。
func TestDictionaryCoversOverheadMetrics(t *testing.T) {
	dict := loadOverheadDictionary(t)
	emitted := map[string]bool{}
	for _, m := range allMetricsFixtureRecord()["metrics"].([]map[string]any) {
		emitted[m["name"].(string)] = true
	}
	for name := range emitted {
		if !dict[name] {
			t.Errorf("emitted metric %q is missing from docs/metrics-help.csv (dictionary drift)", name)
		}
	}
	for name := range dict {
		if !emitted[name] {
			t.Errorf("dictionary row %q is never emitted by sensor.overhead (stale row?)", name)
		}
	}
	for _, name := range MetricDictionary {
		if !emitted[name] || !dict[name] {
			t.Errorf("MetricDictionary entry %q not aligned with emitted/dictionary set", name)
		}
	}
	if len(dict) != len(MetricDictionary) {
		t.Errorf("dictionary rows = %d, MetricDictionary = %d", len(dict), len(MetricDictionary))
	}
}
