package cpu

import (
	"testing"
)

func TestLoadAvg_ToMetrics(t *testing.T) {
	la := &LoadAvg{OneMin: 0.5, FiveMin: 1.0, FifteenMin: 2.5}
	const ts int64 = 1_700_000_000_000_000_000
	metrics := la.ToMetrics(ts)
	if len(metrics) != 3 {
		t.Fatalf("len(metrics) = %d, want 3", len(metrics))
	}

	wantPeriods := map[string]float64{
		"1":  0.5,
		"5":  1.0,
		"15": 2.5,
	}
	gotPeriods := map[string]float64{}
	for _, m := range metrics {
		if m.Name != "cpu_load" {
			t.Errorf("metric name = %q, want cpu_load", m.Name)
		}
		if m.TsNs != uint64(ts) {
			t.Errorf("metric TsNs = %d, want %d", m.TsNs, ts)
		}
		if m.Tags == nil {
			t.Fatalf("nil tags")
		}
		p, ok := m.Tags["period"]
		if !ok {
			t.Errorf("missing tag period")
		}
		if m.NumValue == nil {
			t.Fatalf("nil NumValue")
		}
		gotPeriods[p] = *m.NumValue
	}

	for k, v := range wantPeriods {
		got, ok := gotPeriods[k]
		if !ok {
			t.Errorf("missing period %s", k)
			continue
		}
		if got != v {
			t.Errorf("period %s value = %v, want %v", k, got, v)
		}
	}
}

func TestLoadAvg_ToMetrics_PointersAreIndependent(t *testing.T) {
	// 每个 metric 的 NumValue 应当指向 LoadAvg 中独立的字段，
	// 修改其一不会影响其他指标的值。
	la := &LoadAvg{OneMin: 1, FiveMin: 2, FifteenMin: 3}
	metrics := la.ToMetrics(0)

	// 通过 metrics 中的指针修改 OneMin
	for _, m := range metrics {
		if m.Tags["period"] == "1" {
			*m.NumValue = 99
		}
	}

	// LoadAvg.OneMin 应被同步修改，但 FiveMin/FifteenMin 不变
	if la.OneMin != 99 {
		t.Errorf("la.OneMin = %v, want 99 (pointer should reference field)", la.OneMin)
	}
	if la.FiveMin != 2 || la.FifteenMin != 3 {
		t.Errorf("other fields modified unexpectedly: %+v", la)
	}
}
