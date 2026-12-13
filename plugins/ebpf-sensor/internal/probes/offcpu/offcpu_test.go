package offcpu

import (
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
)

// ---- Top-K ----

func TestTopOff(t *testing.T) {
	m := map[uint32]procOff{
		1: {Comm: "mysql", Count: 3, TotalNS: 300},
		2: {Comm: "redis", Count: 1, TotalNS: 900},
		3: {Comm: "nginx", Count: 2, TotalNS: 300},
	}
	top := topOff(m, 2)
	if len(top) != 2 || top[0].PID != 2 || top[1].PID != 1 {
		t.Fatalf("topOff = %+v（同总量按 pid 升序）", top)
	}
	if topOff(m, 0) != nil {
		t.Fatal("k<=0 应返回 nil")
	}
}

// ---- 发射形态 ----

type fakeEmitter struct {
	records []map[string]any
}

func (f *fakeEmitter) EmitEvent(kind string, value float64, opts bpfevent.EventOptions) error {
	return nil
}

func (f *fakeEmitter) EmitHistogramBatch(kind string, histogramJSON []byte, opts bpfevent.EventOptions, extra map[string]any) error {
	return nil
}

func (f *fakeEmitter) EmitEventArtifactBatch(kind string, value float64, opts bpfevent.EventOptions, artifactName string, artifact map[string]any) error {
	return nil
}

func (f *fakeEmitter) EmitSensorRecord(name string, fields map[string]any) error {
	rec := map[string]any{"record": name}
	for k, v := range fields {
		rec[k] = v
	}
	f.records = append(f.records, rec)
	return nil
}

func TestEmitOffcpuRecords(t *testing.T) {
	em := &fakeEmitter{}
	p := &Probe{em: em, interval: defaultInterval, threshold: defaultThreshold, agentID: "node-1"}

	w := newWindow()
	w.WindowStart = mustTime(t, "2026-12-12T00:00:00Z")
	w.WindowEnd = mustTime(t, "2026-12-12T00:00:15Z")
	w.SwitchOut = 100
	w.SwitchIn = 100
	w.Preempt = 20
	w.Counted = 5
	w.Procs[612] = procOff{Comm: "clickhouse", Count: 5, TotalNS: 500000000, MaxNS: 200000000}
	w.ProcKeys = []uint32{612}
	w.Top = topOff(w.Procs, topK)

	p.emit(w)

	if len(em.records) != 2 {
		t.Fatalf("应发 offcpu.stats + offcpu.top，实际 %d 条", len(em.records))
	}
	if em.records[0]["record"] != "offcpu.stats" || em.records[1]["record"] != "offcpu.top" {
		t.Fatalf("记录名错误: %v %v", em.records[0]["record"], em.records[1]["record"])
	}
	stats := em.records[0]
	if stats["counted"] != uint64(5) || stats["preempt"] != uint64(20) {
		t.Fatalf("stats 字段错误: %+v", stats)
	}
	top := em.records[1]["top"].([]map[string]any)
	if len(top) != 1 || top[0]["comm"] != "clickhouse" || top[0]["total_ns"] != uint64(500000000) {
		t.Fatalf("top 条目错误: %+v", top)
	}

	// 空 Top：只发 stats。
	em2 := &fakeEmitter{}
	p2 := &Probe{em: em2, interval: defaultInterval, threshold: defaultThreshold, agentID: "n"}
	p2.emit(newWindow())
	if len(em2.records) != 1 {
		t.Fatalf("空窗口只应发 stats: %d", len(em2.records))
	}
}

// ---- 阈值默认值 ----

func TestNewDefaults(t *testing.T) {
	p := New(nil, 0, 0, "n")
	if p.interval != defaultInterval || p.threshold != defaultThreshold {
		t.Fatalf("默认值错误: %v %v", p.interval, p.threshold)
	}
	if p.Name() != Name {
		t.Fatalf("Name = %q", p.Name())
	}
	if p.threshold <= 0 {
		t.Fatal("阈值必须为正")
	}
}

// ---- 时间解析辅助 ----

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("parse %s: %v", s, err)
	}
	return tm
}
