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

// ---- #48 配对状态机模拟（scripted event sequences → 计数/延迟断言） ----

// pairSim 是 irq_kern.c handler_entry/handler_exit 状态机的镜像：BPF C 无法
// 在宿主单测直接驱动，按同一语义（per-槽位 ts、0=无、钳制截断、越界计数）
// 复刻事件序列。C 侧改动必须同步本实现。
type pairSample struct {
	id    uint32
	latUS uint64
}

type pairSim struct {
	slots      map[uint32]uint64 // id → 起始 ts（0=无未配对 entry）
	entries    uint64
	exits      uint64
	noStart    uint64
	truncated  uint64
	outOfRange uint64
	samples    []pairSample
}

func newPairSim() *pairSim { return &pairSim{slots: map[uint32]uint64{}} }

// entry 对应 handler_entry：越界在 entry 侧计 out_of_range，否则记槽位 ts。
func (s *pairSim) entry(id, maxID, tsNS uint64) {
	if id >= maxID {
		s.outOfRange++
		return
	}
	s.entries++
	s.slots[uint32(id)] = tsNS
}

// exit 对应 handler_exit：无 ts → noStart；否则配对、按 cap 钳制并清槽位。
func (s *pairSim) exit(id, maxID, tsNS, capUS uint64) {
	if id >= maxID {
		return // 与 C 一致：exit 侧越界静默（entry 侧已计数，避免双计）
	}
	start := s.slots[uint32(id)]
	if start == 0 {
		s.noStart++
		return
	}
	s.exits++
	latUS := (tsNS - start) / 1000
	s.slots[uint32(id)] = 0
	if latUS > capUS {
		s.truncated++
		latUS = capUS
	}
	s.samples = append(s.samples, pairSample{id: uint32(id), latUS: latUS})
}

// TestPairSimNestedInterleaved：同 CPU 嵌套（A entry, B entry, B exit, A exit）
// 跨槽位互不串扰——各自延迟精确。
func TestPairSimNestedInterleaved(t *testing.T) {
	s := newPairSim()
	const capUS = 1_000_000
	s.entry(24, 256, 1_000_000)           // A 进入
	s.entry(25, 256, 1_010_000)           // B 打断 A（10µs 后）
	s.exit(25, 256, 1_110_000, capUS)     // B 先出 → 100µs
	s.exit(24, 256, 1_500_000, capUS)     // A 后出 → 500µs
	if s.exits != 2 || s.noStart != 0 || s.truncated != 0 {
		t.Fatalf("嵌套配对计数错误: %+v", s)
	}
	if len(s.samples) != 2 || s.samples[0] != (pairSample{25, 100}) || s.samples[1] != (pairSample{24, 500}) {
		t.Fatalf("嵌套延迟应各自精确: %+v", s.samples)
	}
}

// TestPairSimSequentialSameID：同一 id 快速连发（共享中断线多 action/软中断
// 顺序重入）——逐次精确配对，无残留。
func TestPairSimSequentialSameID(t *testing.T) {
	s := newPairSim()
	const capUS = 1_000_000
	for i := uint64(0); i < 3; i++ {
		base := 1_000_000 + i*1_000_000
		s.entry(7, 256, base)
		s.exit(7, 256, base+42_000, capUS)
	}
	if s.exits != 3 || s.noStart != 0 || len(s.samples) != 3 {
		t.Fatalf("连发配对错误: %+v", s)
	}
	for i, sm := range s.samples {
		if sm.latUS != 42 {
			t.Fatalf("第 %d 次延迟应 42µs，got %d", i, sm.latUS)
		}
	}
	if s.slots[7] != 0 {
		t.Fatal("配对后槽位必须清零")
	}
}

// TestPairSimExitWithoutEntry：exit 无 entry（attach 竞态）→ exits_no_start，
// 不产样本。
func TestPairSimExitWithoutEntry(t *testing.T) {
	s := newPairSim()
	s.exit(9, 256, 1_000_000, 1_000_000)
	if s.noStart != 1 || s.exits != 0 || len(s.samples) != 0 {
		t.Fatalf("无 entry 的 exit 应只计 noStart: %+v", s)
	}
}

// TestPairSimEntryWithoutExitReuse：entry 后 exit 丢失（探针中途卸载类竞态）
// ——残留 ts 被下一次 entry 覆盖，不产生负延迟；再来的孤立 exit 计 noStart。
func TestPairSimEntryWithoutExitReuse(t *testing.T) {
	s := newPairSim()
	const capUS = 1_000_000
	s.entry(3, 256, 1_000_000) // exit 丢失
	s.entry(3, 256, 10_000_000)
	s.exit(3, 256, 10_500_000, capUS)
	if len(s.samples) != 1 || s.samples[0].latUS != 500 {
		t.Fatalf("覆盖后应从新 entry 起算 500µs: %+v", s.samples)
	}
	s.exit(3, 256, 11_000_000, capUS) // 孤立 exit
	if s.noStart != 1 {
		t.Fatalf("孤立 exit 应计 noStart: %+v", s)
	}
	for _, sm := range s.samples {
		if sm.latUS > capUS {
			t.Fatalf("不应出现超上限样本: %+v", sm)
		}
	}
}

// TestPairSimTruncatedCap：超 1s 离群值钳制进直方图并计 truncated（无负值）。
func TestPairSimTruncatedCap(t *testing.T) {
	s := newPairSim()
	const capUS = 1_000_000
	s.entry(1, 256, 1_000_000)
	s.exit(1, 256, 2_001_000_000, capUS) // 2s
	if s.truncated != 1 || len(s.samples) != 1 || s.samples[0].latUS != capUS {
		t.Fatalf("超上限应钳制为 1s 并计 truncated: %+v", s)
	}
}

// TestPairSimOutOfRange：irq≥256 / vec≥32 不入直方图，entry 侧计
// out_of_range（exit 侧静默，避免双计）——对账 gap 显式可解释。
func TestPairSimOutOfRange(t *testing.T) {
	s := newPairSim()
	s.entry(300, 256, 1_000_000)
	s.exit(300, 256, 2_000_000, 1_000_000)
	s.entry(40, 32, 1_000_000) // vec 越界（软中断上界 32）
	s.exit(40, 32, 1_000_000, 1_000_000)
	if s.outOfRange != 2 || s.entries != 0 || s.exits != 0 || len(s.samples) != 0 {
		t.Fatalf("越界事件应只计 out_of_range: %+v", s)
	}
}

// TestEmitIrqStatsOutOfRange：out_of_range>0 的窗口必须在 irq.stats 可见并带
// degraded 说明（绝不静默丢覆盖外事件）。
func TestEmitIrqStatsOutOfRange(t *testing.T) {
	em := &fakeEmitter{}
	p := &Probe{
		em: em, interval: defaultInterval, agentID: "node-1",
		irqNames:   map[uint32]string{},
		interrupts: func() (string, error) { return "", nil },
	}
	w := newWindow()
	w.WindowStart = mustTime(t, "2026-12-12T00:00:17Z")
	w.WindowEnd = mustTime(t, "2026-12-12T00:00:32Z")
	w.IrqCounters.Entries = 10
	w.IrqCounters.OutOfRange = 5
	w.Degraded = append(w.Degraded, "IRQ/vec 超出直方图覆盖（irq>=256/vec>=32）：5 次仅计入 irq.stats.out_of_range")

	if err := p.emit(w); err != nil {
		t.Fatalf("emit: %v", err)
	}
	var stats map[string]any
	for _, r := range em.records {
		if r["record"] == "irq.stats" {
			stats = r
		}
	}
	if stats == nil {
		t.Fatalf("缺少 irq.stats: %+v", em.records)
	}
	if stats["out_of_range"] != uint64(5) {
		t.Fatalf("irq.stats 应带 out_of_range=5: %+v", stats)
	}
	deg, _ := stats["degraded"].([]string)
	if len(deg) != 1 || !strings.Contains(deg[0], "覆盖") {
		t.Fatalf("degraded 应含覆盖说明: %+v", stats["degraded"])
	}
}

// ---- #63 sched_migrate_task 布局解析（tracefs format → mig_cfg） ----

// migrateFormat70 是 7.0 内核实测的 format 文本（comm 是 __data_loc 且在最前，
// 这正是旧硬编码读成 dest_cpu 的布局）。
const migrateFormat70 = `name: sched_migrate_task
ID: 203
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
	field:int common_pid;	offset:4;	size:4;	signed:1;

	field:__data_loc char[] comm;	offset:8;	size:4;	signed:0;
	field:pid_t pid;	offset:12;	size:4;	signed:1;
	field:int prio;	offset:16;	size:4;	signed:1;
	field:int orig_cpu;	offset:20;	size:4;	signed:1;
	field:int dest_cpu;	offset:24;	size:4;	signed:1;

print fmt: "comm=%s pid=%d prio=%d orig_cpu=%d dest_cpu=%d", __get_str(comm), REC->pid, REC->prio, REC->orig_cpu, REC->dest_cpu
`

// migrateFormatLegacy 是老内核形态：内联 char[16] comm 排在最后。
const migrateFormatLegacy = `name: sched_migrate_task
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:int common_pid;	offset:4;	size:4;	signed:1;

	field:pid_t pid;	offset:8;	size:4;	signed:1;
	field:int prio;	offset:12;	size:4;	signed:1;
	field:int dest_cpu;	offset:16;	size:4;	signed:1;
	field:char comm[16];	offset:20;	size:16;	signed:0;
`

func TestParseMigrateFormat(t *testing.T) {
	// 1) 7.0 实测布局：comm=__data_loc@8, pid@12, 固定区 28。
	got, ok := parseMigrateFormat(migrateFormat70)
	if !ok {
		t.Fatal("7.0 format 应解析成功")
	}
	if got.Valid != 1 || got.Fixed != 28 || got.CommOff != 8 || got.CommDloc != 1 || got.PidOff != 12 {
		t.Fatalf("7.0 布局解析错误: %+v", got)
	}
	// 关键回归：pid 必须是 12（旧硬编码是 24 → 读到 dest_cpu）。
	if got.PidOff == 24 {
		t.Fatal("pid 偏移不得回到旧的错误值 24")
	}

	// 2) 老内核形态：内联 comm@20, pid@8, 固定区 36。
	got2, ok := parseMigrateFormat(migrateFormatLegacy)
	if !ok {
		t.Fatal("老内核 format 应解析成功")
	}
	if got2.Valid != 1 || got2.Fixed != 36 || got2.CommOff != 20 || got2.CommDloc != 0 || got2.PidOff != 8 {
		t.Fatalf("老内核布局解析错误: %+v", got2)
	}

	// 3) 缺 pid → 拒绝（宁可只计数，不按猜的偏移读）。
	if _, ok := parseMigrateFormat(strings.Replace(migrateFormat70, "field:pid_t pid;", "field:int nope;", 1)); ok {
		t.Fatal("缺 pid 字段应拒绝")
	}
	// 4) 空输入 → 拒绝。
	if _, ok := parseMigrateFormat(""); ok {
		t.Fatal("空 format 应拒绝")
	}
	// 5) 固定区超 BPF 支持上限（>48）→ 拒绝，不能让 BPF 按越界偏移读。
	huge := strings.Replace(migrateFormat70, "offset:24;", "offset:200;", 1)
	if _, ok := parseMigrateFormat(huge); ok {
		t.Fatal("固定区越界应拒绝")
	}
}

// TestMigrateLayoutMatchesBPUBounds Go 侧的拒绝条件必须覆盖 BPF 侧的
// 缓冲区边界（fixed ∈ [16,48]）——「Go 放行、BPF 按越界偏移读」会变成
// 静默丢归属或读到下一条事件的字节。其余关系式（pid_off+4 ≤ fixed 等）
// 由 fixed := max(offset+size) 的构造天然满足，属防御性冗余。
func TestMigrateLayoutMatchesBPUBounds(t *testing.T) {
	const tiny = `name: sched_migrate_task
format:
	field:__data_loc char[] comm;	offset:0;	size:4;	signed:0;
	field:pid_t pid;	offset:4;	size:4;	signed:1;
`
	// 固定区 8 字节 < BPF 下限 16 → 拒绝。
	if _, ok := parseMigrateFormat(tiny); ok {
		t.Error("fixed<16 应被拒绝（BPF 侧 buf 下界）")
	}
	// 固定区 64 字节 > BPF 上限 48 → 拒绝。
	tooBig := strings.Replace(migrateFormat70, "offset:24;", "offset:60;", 1)
	if _, ok := parseMigrateFormat(tooBig); ok {
		t.Error("fixed>48 应被拒绝（BPF 侧 buf 上界）")
	}
	// 边界值：固定区恰好 48 字节 → 放行（BPF 读 fixed+16 = 64 = buf 大小）。
	const edge = `name: sched_migrate_task
format:
	field:__data_loc char[] comm;	offset:8;	size:4;	signed:0;
	field:pid_t pid;	offset:12;	size:4;	signed:1;
	field:long pad;	offset:16;	size:32;	signed:0;
`
	layout, ok := parseMigrateFormat(edge)
	if !ok || layout.Fixed != 48 {
		t.Fatalf("fixed=48 应放行: ok=%v layout=%+v", ok, layout)
	}
}

// TestReadTracefsFileInjectable 注入点存在（生产读标准挂载点，测试可替换）。
func TestReadTracefsFileInjectable(t *testing.T) {
	orig := readTracefsFile
	defer func() { readTracefsFile = orig }()
	readTracefsFile = func(rel string) string {
		if rel != migrateFormatRel {
			t.Errorf("读取路径 = %q", rel)
		}
		return migrateFormat70
	}
	layout, ok := parseMigrateFormat(readTracefsFile(migrateFormatRel))
	if !ok || layout.PidOff != 12 {
		t.Fatalf("注入读取后应解析成功: %+v", layout)
	}
}

// TestTopWakeOrdersByCount #63：Top-K 按 count 排序，背景 count=1 的
// ~1e9 ns 极值不再压顶（否则容器富化的 top_pid 永远落不到测试负载上）。
func TestTopWakeOrdersByCount(t *testing.T) {
	m := map[uint32]wakeProc{
		100: {Comm: "bg-outlier", Count: 1, TotalNS: 1_000_000_000, MaxNS: 1_000_000_000},
		200: {Comm: "worker-a", Count: 500, TotalNS: 5_000_000, MaxNS: 1_000_000},
		300: {Comm: "worker-b", Count: 500, TotalNS: 9_000_000, MaxNS: 2_000_000},
		400: {Comm: "worker-c", Count: 3, TotalNS: 30_000_000, MaxNS: 30_000_000},
	}
	top := topWake(m, 2)
	if len(top) != 2 {
		t.Fatalf("应取 2 条: %d", len(top))
	}
	// count=500 的两条并列第一，按 TotalNS 次级降序 → 300, 200。
	if top[0].PID != 300 || top[1].PID != 200 {
		t.Fatalf("排序错误: want [300 200], got [%d %d]", top[0].PID, top[1].PID)
	}
	// count=1/1e9 的背景极值必须被挤出 Top-2。
	for _, e := range top {
		if e.PID == 100 {
			t.Fatal("背景 count=1 极值不应进入 Top-K")
		}
	}
	// 不设最小计数门槛：count=1 的条目仍参与排序、只是排后面（不静默截断）。
	all := topWake(m, 10)
	if len(all) != 4 {
		t.Fatalf("不设门槛应返回全部 4 条: %d", len(all))
	}
	if all[3].PID != 100 {
		t.Fatalf("count=1 条目应保留在末位: %+v", all)
	}
}
