package vfs

import (
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/histolog"
)

// fakeEmitter 与 golden-vector 校验器对齐（同 reclaim 包的假件）。
type fakeEmitter struct {
	histograms []histRow
	events     []map[string]any
	artifacts  []artRow
	records    []map[string]any
}

type histRow struct {
	kind     string
	histJSON []byte
	labels   map[string]any
	extra    map[string]any
}

type artRow struct {
	kind     string
	value    float64
	labels   map[string]any
	artifact map[string]any
}

func (f *fakeEmitter) EmitEvent(kind string, value float64, opts bpfevent.EventOptions) error {
	ev, err := bpfevent.NewEventNow(kind, value, opts)
	if err != nil {
		return err
	}
	f.events = append(f.events, ev)
	return nil
}

func (f *fakeEmitter) EmitHistogramBatch(kind string, histogramJSON []byte, opts bpfevent.EventOptions, extra map[string]any) error {
	if err := bpfevent.ValidateHistogram(histogramJSON); err != nil {
		return err
	}
	f.histograms = append(f.histograms, histRow{kind: kind, histJSON: histogramJSON, labels: opts.Labels, extra: extra})
	return nil
}

func (f *fakeEmitter) EmitEventArtifactBatch(kind string, value float64, opts bpfevent.EventOptions, artifactName string, artifact map[string]any) error {
	ev, err := bpfevent.NewEventNow(kind, value, opts)
	if err != nil {
		return err
	}
	f.events = append(f.events, ev)
	artifact["record"] = artifactName
	f.artifacts = append(f.artifacts, artRow{kind: kind, value: value, labels: opts.Labels, artifact: artifact})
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

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("parse %s: %v", s, err)
	}
	return tm
}

// ---- page_fault_user 布局核对 ----

// 模拟 x86（5.9+）带 error_code 字段的 format 文本。
const pfFormatX86 = `name: page_fault_user
ID: 1234
format:
	field:unsigned short common_type;	offset:0;	size:2;
	field:unsigned long address;	offset:8;	size:8;
	field:unsigned long ip;	offset:16;	size:8;
	field:unsigned long error_code;	offset:24;	size:8;

print fmt: "address=%p ip=%p error_code=%lu", ...
`

// 老布局（<5.9）：无 error_code 字段。
const pfFormatOld = `name: page_fault_user
format:
	field:unsigned long address;	offset:8;	size:8;
	field:unsigned long ip;	offset:16;	size:8;

print fmt: "address=%p ip=%p", ...
`

func TestPageFaultUserLayout(t *testing.T) {
	orig := readTracefsFile
	defer func() { readTracefsFile = orig }()

	readTracefsFile = func(rel string) string { return pfFormatX86 }
	l, err := pageFaultUserLayout()
	if err != nil {
		t.Fatalf("x86 layout: %v", err)
	}
	if l.addrOff != 8 || l.errOff != 24 || !l.hasErr {
		t.Fatalf("x86 layout = %+v, want addr@8 err@24", l)
	}

	readTracefsFile = func(rel string) string { return pfFormatOld }
	l2, err := pageFaultUserLayout()
	if err != nil || l2.hasErr {
		t.Fatalf("老布局应可解析但无 error_code: %+v %v", l2, err)
	}

	// 非 x86 / tracefs 未挂载：明确错误（调用方走 vmstat 回退）。
	readTracefsFile = func(rel string) string { return "" }
	if _, err := pageFaultUserLayout(); err == nil {
		t.Fatal("无 format 应返回错误")
	}
}

// ---- Top-K ----

func TestTopByValue(t *testing.T) {
	m := map[uint32]namedCount{
		1: {Comm: "a", Value: 5},
		2: {Comm: "b", Value: 9},
		3: {Comm: "c", Value: 9},
		4: {Comm: "d", Value: 1},
	}
	top := topByValue(m, 2)
	if len(top) != 2 || top[0].PID != 2 || top[1].PID != 3 {
		t.Fatalf("topByValue = %+v", top)
	}
}

func TestTopProcsForKind(t *testing.T) {
	m := map[uint32]procAgg{
		1: {Comm: "mysql", Count: [vkNum]uint64{0, 0, 0, 10}, TotalNS: [vkNum]uint64{0, 0, 0, 1000}},
		2: {Comm: "redis", Count: [vkNum]uint64{3, 0, 0, 2}, TotalNS: [vkNum]uint64{5, 0, 0, 5000}},
	}
	top := topProcsForKind(m, vkFsync, 5)
	if len(top) != 2 || top[0].PID != 2 || top[1].PID != 1 {
		t.Fatalf("topProcsForKind(fsync) = %+v", top)
	}
	if top := topProcsForKind(m, vkWrite, 5); len(top) != 0 {
		t.Fatalf("无样本维度应返回空: %+v", top)
	}
}

// ---- 发射形态（对齐 golden-vector 形状） ----

func newTestProbe(em *fakeEmitter) *Probe {
	return &Probe{
		em:          em,
		interval:    defaultInterval,
		agentID:     "node-1",
		slowFsyncUS: defaultSlowFsyncUS,
		pfMode:      "bpf",
	}
}

func TestEmitKindHistograms(t *testing.T) {
	em := &fakeEmitter{}
	p := newTestProbe(em)

	w := newWindow()
	w.WindowStart = mustTime(t, "2026-12-12T00:00:00Z")
	w.WindowEnd = mustTime(t, "2026-12-12T00:00:15Z")
	w.Kinds[vkRead].Slots = make([]uint64, histolog.MaxSlots)
	w.Kinds[vkRead].Slots[histolog.Log2Slot(412)] = 2 // golden: vfs_read_ok value=412
	w.Kinds[vkRead].Count = 2
	w.Kinds[vkRead].Bytes = 8192
	w.Kinds[vkFsync].Slots = make([]uint64, histolog.MaxSlots)
	w.Kinds[vkFsync].Slots[histolog.Log2Slot(7300)] = 4 // golden: vfs_fsync_ok value=7300
	w.Kinds[vkFsync].Count = 4
	w.SlowFsync[910] = namedCount{Comm: "postgres", Value: 2}
	w.SlowFsyncSum = 2
	w.Procs[910] = procAgg{Comm: "postgres", Count: [vkNum]uint64{2, 0, 0, 4}, TotalNS: [vkNum]uint64{824, 0, 0, 29200}}

	if err := p.emit(w); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if len(em.histograms) != 2 {
		t.Fatalf("应发射 2 条直方图（有样本维度），实际 %d", len(em.histograms))
	}
	if em.histograms[0].kind != KindRead || em.histograms[1].kind != KindFsync {
		t.Fatalf("kind 顺序错误: %s, %s", em.histograms[0].kind, em.histograms[1].kind)
	}
	if em.histograms[1].labels["slow_fsync"] != uint64(2) {
		t.Fatalf("fsync 事件缺 slow_fsync 标签: %v", em.histograms[1].labels)
	}
	if em.histograms[0].labels["top_comm"] != "postgres" {
		t.Fatalf("read 事件缺 top_comm 标签: %v", em.histograms[0].labels)
	}
	if _, ok := em.histograms[1].extra["slow_fsync_top"]; !ok {
		t.Fatalf("fsync 产物应带 slow_fsync_top: %v", em.histograms[1].extra)
	}
	// stats 记录包含降级/计数信息。
	if len(em.records) != 1 || em.records[0]["record"] != "vfs.stats" {
		t.Fatalf("应发一条 vfs.stats: %+v", em.records)
	}
}

func TestEmitMajorFaultBpfMode(t *testing.T) {
	em := &fakeEmitter{}
	p := newTestProbe(em)

	w := newWindow()
	w.WindowStart = mustTime(t, "2026-12-12T00:00:00Z")
	w.WindowEnd = mustTime(t, "2026-12-12T00:00:15Z")
	w.PF[612] = namedCount{Comm: "clickhouse", Value: 17} // golden: memory_major_fault_ok
	w.PFKeys = []uint32{612}
	w.PFTotal = 17

	if err := p.emit(w); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if len(em.events) != 1 {
		t.Fatalf("应发 1 条 major fault 事件，实际 %d", len(em.events))
	}
	ev := em.events[0]
	if ev["kind"] != KindMajFlt {
		t.Fatalf("kind = %v", ev["kind"])
	}
	if em.artifacts[0].value != 17 || em.artifacts[0].labels["top_comm"] != "clickhouse" {
		t.Fatalf("value/标签错误: %+v", em.artifacts[0])
	}
	if em.artifacts[0].artifact["mode"] != "page_fault_user" {
		t.Fatalf("mode 错误: %+v", em.artifacts[0].artifact)
	}
}

func TestEmitMajorFaultFallback(t *testing.T) {
	em := &fakeEmitter{}
	p := newTestProbe(em)

	w := newWindow()
	w.WindowStart = mustTime(t, "2026-12-12T00:00:00Z")
	w.WindowEnd = mustTime(t, "2026-12-12T00:00:15Z")
	w.PFFallback = true
	w.PFFallbackDelta = 17

	if err := p.emit(w); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if len(em.events) != 1 {
		t.Fatalf("回退路径应发 1 条事件，实际 %d", len(em.events))
	}
	labels := em.artifacts[0].labels
	if labels["degraded"] != true || labels["source"] != "proc-vmstat" {
		t.Fatalf("回退事件必须带 degraded/source 标注: %v", labels)
	}
	if em.artifacts[0].artifact["mode"] != "vmstat-fallback" {
		t.Fatalf("回退产物 mode 错误: %+v", em.artifacts[0].artifact)
	}

	// 差值为 0 的窗口不发事件。
	em2 := &fakeEmitter{}
	p2 := newTestProbe(em2)
	w2 := newWindow()
	w2.WindowStart = w.WindowStart
	w2.WindowEnd = w.WindowEnd
	w2.PFFallback = true
	if err := p2.emit(w2); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if len(em2.events) != 0 {
		t.Fatalf("零差值窗口不应发事件: %d", len(em2.events))
	}
}

func TestVMStatDeltaLogic(t *testing.T) {
	em := &fakeEmitter{}
	p := newTestProbe(em)
	reads := []uint64{100, 117, 117, 150}
	p.readVMStat = func() (uint64, error) {
		v := reads[0]
		reads = reads[1:]
		return v, nil
	}
	p.pfMode = "vmstat-fallback"
	p.lastVMStat, _ = p.readVMStatBase()

	d1 := vmstatDelta(&p.lastVMStat, 117)
	d2 := vmstatDelta(&p.lastVMStat, 117)
	d3 := vmstatDelta(&p.lastVMStat, 150)
	if d1 != 17 || d2 != 0 || d3 != 33 {
		t.Fatalf("pgmajfault 差值错误: %d,%d,%d", d1, d2, d3)
	}
}

// vmstatDelta 是 collect 中回退路径差值逻辑的纯函数形态。
func vmstatDelta(last *uint64, cur uint64) uint64 {
	var d uint64
	if cur >= *last {
		d = cur - *last
	}
	*last = cur
	return d
}

// ---- 降级决策 ----

func bpfOKReport() features.Report {
	return features.Report{KernelRelease: "6.1.5", Checks: []features.Check{
		{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: features.CheckTracepoint, OK: true, Detail: "ok"},
	}}
}

func TestCheckDecisions(t *testing.T) {
	em := &fakeEmitter{}
	p := New(em, 0, 0, "node-1")
	if p.Name() != Name {
		t.Fatalf("Name = %q", p.Name())
	}
	if d := p.Check(bpfOKReport()); !d.Enabled {
		t.Fatalf("能力齐全应启用: %+v", d)
	}
	rep := bpfOKReport()
	rep.Checks[1].OK = false
	rep.Checks[1].Detail = "verifier rejected"
	if d := p.Check(rep); d.Enabled || !strings.Contains(d.Reason, features.CheckTracepoint) {
		t.Fatalf("缺 tracepoint 应禁用且带原因: %+v", d)
	}
}
