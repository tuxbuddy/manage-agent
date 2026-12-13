package irq

import (
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/histolog"
)

type fakeEmitter struct {
	histograms []histRow
	events     []map[string]any
	records    []map[string]any
}

type histRow struct {
	kind     string
	histJSON []byte
	labels   map[string]any
	extra    map[string]any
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

// procInterruptsFixture 模拟 /proc/interrupts 的真实文本形状。
const procInterruptsFixture = `           CPU0       CPU1       
  0:         31          0   IO-APIC   2-edge      timer
 24:     123456      78901   PCI-MSI 1048576-edge      virtio0-input.0
 25:       9100       2200   PCI-MSI 1048577-edge      virtio0-output.0
 42:        999        888   PCI-MSI 540672-edge      nvme0q1
NMI:          5          3   Non-maskable interrupts
LOC:     100000      99999   Local timer interrupts
IPI:          0          0   Rescheduling interrupts
MIS:          0          0   PCI MSI
`

func TestParseIRQInterrupts(t *testing.T) {
	m := parseIRQInterrupts(procInterruptsFixture, 2)
	if m[24] != "virtio0-input.0" || m[25] != "virtio0-output.0" || m[42] != "nvme0q1" {
		t.Fatalf("设备名映射错误: %v", m)
	}
	if _, ok := m[0]; !ok || m[0] != "timer" {
		t.Fatalf("IRQ 0 应映射到 timer: %v", m)
	}
	// NMI/LOC/IPI/MIS 等非编号行必须被跳过，绝不编造映射。
	if len(m) != 4 {
		t.Fatalf("应只解析出 4 条编号映射，实际 %d: %v", len(m), m)
	}
	// 全空/乱文本：返回空表（调用方回退 IRQ 编号）。
	if got := parseIRQInterrupts("", 2); len(got) != 0 {
		t.Fatalf("空文本应为空表: %v", got)
	}
}

func TestSoftIRQLabel(t *testing.T) {
	if softIRQLabel(3) != "NET_RX" || softIRQLabel(0) != "HI" || softIRQLabel(9) != "RCU" {
		t.Fatalf("已知 vec 名称错误: %s", softIRQLabel(3))
	}
	if softIRQLabel(10) != "vec10" {
		t.Fatalf("未知 vec 应输出编号: %s", softIRQLabel(10))
	}
}

func TestTopIDs(t *testing.T) {
	aggs := map[uint32]aggStat{
		24: {Count: 10},
		25: {Count: 99},
		42: {Count: 99},
	}
	got := topIDs([]uint32{24, 25, 42}, aggs, 2)
	if len(got) != 2 || got[0] != 25 || got[1] != 42 {
		t.Fatalf("topIDs = %v（同计数按编号升序）", got)
	}
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("parse %s: %v", s, err)
	}
	return tm
}

func TestEmitIrqAndWakeEvents(t *testing.T) {
	em := &fakeEmitter{}
	p := &Probe{
		em: em, interval: defaultInterval, agentID: "node-1",
		irqNames:   map[uint32]string{24: "virtio0-input.0"},
		interrupts: func() (string, error) { return "", nil },
	}

	w := newWindow()
	w.WindowStart = mustTime(t, "2026-12-12T00:00:17Z")
	w.WindowEnd = mustTime(t, "2026-12-12T00:00:32Z")

	// 硬中断：golden irq_hardirq_ok（irq=24, device=virtio0-input.0）量级对齐。
	irqAgg := aggStat{Slots: make([]uint64, histolog.MaxSlots), Count: 12}
	irqAgg.Slots[histolog.Log2Slot(210)] = 12
	w.IrqAggs[24] = irqAgg
	w.IrqKeys = []uint32{24}

	// 软中断：golden irq_softirq_ok（type=NET_RX）。
	sqAgg := aggStat{Slots: make([]uint64, histolog.MaxSlots), Count: 30}
	sqAgg.Slots[histolog.Log2Slot(1560)] = 30
	w.SoftirqAggs[3] = sqAgg
	w.SoftirqKeys = []uint32{3}

	// 唤醒延迟：golden sched_wakeup_latency_ok（pid=77, comm=java）量级对齐。
	w.WakeHist[histolog.Log2Slot(8600)] = 5
	w.WakeProcs[77] = wakeProc{Comm: "java", Count: 5, TotalNS: 43000, MaxNS: 8600}
	w.WakeKeys = []uint32{77}

	// 迁移：golden sched_migrations_ok（pid=77, comm=java, value=3）。
	w.Migs[77] = migEntry{Comm: "java", Count: 3}
	w.MigKeys = []uint32{77}
	w.WakeCounters.Migrations = 3

	if err := p.emit(w); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if len(em.histograms) != 3 {
		t.Fatalf("应发 3 条直方图（hardirq/softirq/wake），实际 %d", len(em.histograms))
	}
	kinds := []string{em.histograms[0].kind, em.histograms[1].kind, em.histograms[2].kind}
	if kinds[0] != KindHardIRQ || kinds[1] != KindSoftIRQ || kinds[2] != KindWake {
		t.Fatalf("kind 顺序错误: %v", kinds)
	}
	if em.histograms[0].labels["irq"] != "24" || em.histograms[0].labels["device"] != "virtio0-input.0" {
		t.Fatalf("hardirq 标签错误: %v", em.histograms[0].labels)
	}
	if em.histograms[1].labels["type"] != "NET_RX" {
		t.Fatalf("softirq 标签错误: %v", em.histograms[1].labels)
	}
	if em.histograms[2].labels["scope"] != "remote-wakeup" || em.histograms[2].labels["top_comm"] != "java" {
		t.Fatalf("wake 标签错误: %v", em.histograms[2].labels)
	}
	// 迁移事件已过共享校验器（NewEventNow 校验 kind/unit/labels）。
	if len(em.events) != 1 || em.events[0]["kind"] != KindMigr {
		t.Fatalf("应发 1 条迁移计数事件: %+v", em.events)
	}

	// 无设备名映射时：保留 IRQ 编号，不编造设备名。
	em2 := &fakeEmitter{}
	p2 := &Probe{
		em: em2, interval: defaultInterval, agentID: "n",
		irqNames:   map[uint32]string{},
		interrupts: func() (string, error) { return "", nil },
	}
	w2 := newWindow()
	w2.WindowStart = w.WindowStart
	w2.WindowEnd = w.WindowEnd
	a2 := aggStat{Slots: make([]uint64, histolog.MaxSlots), Count: 1}
	a2.Slots[histolog.Log2Slot(100)] = 1
	w2.IrqAggs[999] = a2
	w2.IrqKeys = []uint32{999}
	if err := p2.emit(w2); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if _, ok := em2.histograms[0].labels["device"]; ok {
		t.Fatalf("无映射时不应有 device 标签: %v", em2.histograms[0].labels)
	}
	if em2.histograms[0].labels["irq"] != "999" {
		t.Fatalf("应保留 IRQ 编号: %v", em2.histograms[0].labels)
	}
}

// ---- 降级决策 ----

func TestCheckDecisions(t *testing.T) {
	em := &fakeEmitter{}
	p := New(em, 0, "node-1")
	if p.Name() != Name {
		t.Fatalf("Name = %q", p.Name())
	}
	ok := features.Report{KernelRelease: "6.1.5", Checks: []features.Check{
		{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: features.CheckTracepoint, OK: true, Detail: "ok"},
	}}
	if d := p.Check(ok); !d.Enabled {
		t.Fatalf("能力齐全应启用: %+v", d)
	}
	ok.Checks[0].OK = false
	ok.Checks[0].Detail = "operation not permitted"
	if d := p.Check(ok); d.Enabled || !strings.Contains(d.Reason, features.CheckBPFSyscall) {
		t.Fatalf("缺 bpf_syscall 应禁用且带原因: %+v", d)
	}
}
