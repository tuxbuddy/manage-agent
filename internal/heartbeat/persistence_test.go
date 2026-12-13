package heartbeat

import (
	"encoding/json"
	"strings"
	"testing"

	ekitmetrics "github.com/oekit/metrics"
)

// registerTestStats 注册一个测试统计源并在测试结束时清理，避免污染
// 同进程内其它测试（注册表按名覆盖，全局可见）。
func registerTestStats(t *testing.T, name string, fn func() MechanismStats) {
	t.Helper()
	RegisterStats(name, fn)
	t.Cleanup(func() { UnregisterStats(name) })
}

// TestRegisterAndSnapshotStats 验证统计源注册、按名覆盖与稳定排序。
func TestRegisterAndSnapshotStats(t *testing.T) {
	registerTestStats(t, "zz_test", func() MechanismStats {
		return MechanismStats{UsedEntries: 2}
	})
	registerTestStats(t, "aa_test", func() MechanismStats {
		return MechanismStats{UsedEntries: 1}
	})

	stats := SnapshotStats()
	if len(stats) != 2 {
		t.Fatalf("len(stats) = %d, want 2", len(stats))
	}
	// 按机制名排序（稳定上报顺序）。
	if stats[0].Mechanism != "aa_test" || stats[1].Mechanism != "zz_test" {
		t.Fatalf("order = %s, %s; want aa_test, zz_test", stats[0].Mechanism, stats[1].Mechanism)
	}
	// Mechanism 为空时用注册名回填。
	if stats[1].UsedEntries != 2 {
		t.Fatalf("zz UsedEntries = %d, want 2", stats[1].UsedEntries)
	}
}

// TestRegisterStats_Overwrite 同名覆盖（机制单实例，重复构造以最新为准）。
func TestRegisterStats_Overwrite(t *testing.T) {
	registerTestStats(t, "ow_test", func() MechanismStats { return MechanismStats{UsedEntries: 1} })
	RegisterStats("ow_test", func() MechanismStats { return MechanismStats{UsedEntries: 9} })
	stats := SnapshotStats()
	if len(stats) != 1 || stats[0].UsedEntries != 9 {
		t.Fatalf("stats = %+v, want single entry with 9", stats)
	}
}

// TestFields_Empty 验证无注册源时 Fields 为空（心跳不带多余键）。
func TestFields_Empty(t *testing.T) {
	if got := Fields(); len(got) != 0 {
		t.Fatalf("Fields() = %v, want empty", got)
	}
	if got := SystemInfoJSON(); got != nil {
		t.Fatalf("SystemInfoJSON() = %s, want nil", got)
	}
}

// TestFields_PersistenceStats 验证心跳载荷含 persistence_stats 块
// （#42 验收：丢弃/驱逐/降级计数随心跳上报，控制面可查询）。
func TestFields_PersistenceStats(t *testing.T) {
	registerTestStats(t, "report_spool", func() MechanismStats {
		return MechanismStats{
			Mechanism:     "report_spool",
			LimitEntries:  10000,
			LimitBytes:    256 << 20,
			UsedEntries:   3,
			UsedBytes:     1234,
			DroppedTotal:  7,
			EvictedTotal:  2,
			DroppedByType: map[string]int64{"report": 7},
			EvictedByType: map[string]int64{"report": 2},
			Degraded:      false,
			Watermark:     true,
			RetainSec:     3600,
		}
	})

	fields := Fields()
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var payload struct {
		PersistenceStats []MechanismStats `json:"persistence_stats"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(payload.PersistenceStats) != 1 {
		t.Fatalf("persistence_stats len = %d, want 1", len(payload.PersistenceStats))
	}
	st := payload.PersistenceStats[0]
	if st.Mechanism != "report_spool" || st.LimitEntries != 10000 ||
		st.UsedEntries != 3 || st.DroppedTotal != 7 || st.EvictedTotal != 2 ||
		!st.Watermark || st.Degraded || st.RetainSec != 3600 {
		t.Fatalf("stats = %+v", st)
	}
	if st.DroppedByType["report"] != 7 {
		t.Fatalf("dropped_by_type = %v", st.DroppedByType)
	}
}

// TestFields_Blocks 验证可选扩展块（#43 的 edge 离线窗口）注册与省略。
func TestFields_Blocks(t *testing.T) {
	RegisterBlock("edge", func() any { return map[string]any{"offline": true} })
	t.Cleanup(func() { UnregisterBlock("edge") })
	RegisterBlock("nil_block", func() any { return nil })
	t.Cleanup(func() { UnregisterBlock("nil_block") })

	fields := Fields()
	if fields["edge"] == nil {
		t.Fatal("edge block missing")
	}
	if _, ok := fields["nil_block"]; ok {
		t.Fatal("nil block should be omitted")
	}
}

// TestWatermarkHit 验证水位判定的阈值语义（缺省 80%，limit<=0 恒 false）。
func TestWatermarkHit(t *testing.T) {
	cases := []struct {
		used, limit int64
		pct         int
		want        bool
	}{
		{79, 100, 80, false},
		{80, 100, 80, true},
		{100, 100, 80, true},
		{50, 100, 0, false}, // pct=0 → 归一为 80
		{81, 100, 0, true},
		{1, 0, 80, false}, // limit=0（不限）恒 false
		{90, 100, 90, true},
		{89, 100, 90, false},
	}
	for _, c := range cases {
		if got := WatermarkHit(c.used, c.limit, c.pct); got != c.want {
			t.Errorf("WatermarkHit(%d,%d,%d) = %v, want %v",
				c.used, c.limit, c.pct, got, c.want)
		}
	}
}

// TestNormalizeWatermarkPercent 验证阈值归一（越界取缺省 80）。
func TestNormalizeWatermarkPercent(t *testing.T) {
	if got := NormalizeWatermarkPercent(0); got != 80 {
		t.Errorf("0 → %d, want 80", got)
	}
	if got := NormalizeWatermarkPercent(-5); got != 80 {
		t.Errorf("-5 → %d, want 80", got)
	}
	if got := NormalizeWatermarkPercent(150); got != 80 {
		t.Errorf("150 → %d, want 80", got)
	}
	if got := NormalizeWatermarkPercent(95); got != 95 {
		t.Errorf("95 → %d, want 95", got)
	}
}

// TestPersistenceMetricsRegistered 验证 persistence 指标已注册进
// ekitmetrics.Registry（/metrics 抓取面可见，#42 验收）。
func TestPersistenceMetricsRegistered(t *testing.T) {
	registerTestStats(t, "telemetry_spool", func() MechanismStats {
		return MechanismStats{
			Mechanism:     "telemetry_spool",
			LimitBytes:    1024,
			UsedBytes:     900,
			DroppedTotal:  5,
			EvictedTotal:  3,
			DroppedByType: map[string]int64{"events": 5},
			EvictedByType: map[string]int64{"events": 3},
			Degraded:      true,
			Watermark:     true,
		}
	})

	families, err := ekitmetrics.Registry.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	found := map[string]bool{}
	var degradedVal, watermarkVal float64
	var haveDegraded, haveWatermark bool
	for _, f := range families {
		name := f.GetName()
		switch name {
		case "manage_agent_persistence_limit_bytes",
			"manage_agent_persistence_used_bytes",
			"manage_agent_persistence_dropped_total",
			"manage_agent_persistence_evicted_total",
			"manage_agent_persistence_degraded",
			"manage_agent_persistence_watermark":
			found[name] = true
		}
		if name == "manage_agent_persistence_degraded" {
			for _, m := range f.GetMetric() {
				degradedVal = m.GetGauge().GetValue()
				haveDegraded = true
			}
		}
		if name == "manage_agent_persistence_watermark" {
			for _, m := range f.GetMetric() {
				watermarkVal = m.GetGauge().GetValue()
				haveWatermark = true
			}
		}
	}
	for _, want := range []string{
		"manage_agent_persistence_limit_bytes",
		"manage_agent_persistence_used_bytes",
		"manage_agent_persistence_dropped_total",
		"manage_agent_persistence_evicted_total",
		"manage_agent_persistence_degraded",
		"manage_agent_persistence_watermark",
	} {
		if !found[want] {
			t.Errorf("%s missing from registry", want)
		}
	}
	if !haveDegraded || degradedVal != 1 {
		t.Errorf("degraded gauge = %v (present=%v), want 1", degradedVal, haveDegraded)
	}
	if !haveWatermark || watermarkVal != 1 {
		t.Errorf("watermark gauge = %v (present=%v), want 1", watermarkVal, haveWatermark)
	}
}

// TestPersistenceMetricsLabels 验证指标标签值有界（mechanism/payload_type）。
func TestPersistenceMetricsLabels(t *testing.T) {
	registerTestStats(t, "pending_queue", func() MechanismStats {
		return MechanismStats{
			Mechanism:     "pending_queue",
			LimitEntries:  1000,
			UsedEntries:   10,
			DroppedTotal:  2,
			DroppedByType: map[string]int64{"small_data": 2},
		}
	})

	families, err := ekitmetrics.Registry.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, f := range families {
		if f.GetName() != "manage_agent_persistence_dropped_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, lp := range m.GetLabel() {
				labels[lp.GetName()] = lp.GetValue()
			}
			if labels["mechanism"] == "pending_queue" {
				if labels["payload_type"] != "small_data" {
					t.Errorf("payload_type = %q, want small_data", labels["payload_type"])
				}
				if v := m.GetCounter().GetValue(); v != 2 {
					t.Errorf("dropped = %v, want 2", v)
				}
				return
			}
		}
	}
	t.Fatal("pending_queue dropped series not found")
}

// TestSystemInfoJSON 验证 TCP 心跳 SystemInfo 载荷形态。
func TestSystemInfoJSON(t *testing.T) {
	registerTestStats(t, "report_spool", func() MechanismStats {
		return MechanismStats{Mechanism: "report_spool", UsedEntries: 1}
	})
	blob := SystemInfoJSON()
	if len(blob) == 0 {
		t.Fatal("SystemInfoJSON empty")
	}
	if !strings.Contains(string(blob), `"persistence_stats"`) {
		t.Fatalf("blob = %s, want persistence_stats", blob)
	}
	var payload struct {
		PersistenceStats []MechanismStats `json:"persistence_stats"`
	}
	if err := json.Unmarshal(blob, &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(payload.PersistenceStats) != 1 {
		t.Fatalf("stats len = %d", len(payload.PersistenceStats))
	}
}
