package vfs

import (
	"context"
	"errors"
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
		pfTrace:     true,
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

// TestMajorFaultFromVMStatOnly 核心语义（#47）：memory.major_fault 只能来自
// pgmajfault 差值；tracepoint 计数（user_faults，major+minor 混合）只进本地
// 记录，绝不冒充 major——哪怕 tracepoint 计数远大于 major 数。
func TestMajorFaultFromVMStatOnly(t *testing.T) {
	em := &fakeEmitter{}
	p := newTestProbe(em) // pfTrace=true：tracepoint 已挂载

	w := newWindow()
	w.WindowStart = mustTime(t, "2026-12-12T00:00:00Z")
	w.WindowEnd = mustTime(t, "2026-12-12T00:00:15Z")
	w.MajFltDeltaOK = true
	w.MajFltDelta = 17 // pgmajfault 差值：真正的 major 数
	w.PFTraceActive = true
	w.UserFaults = 500 // tracepoint 计数：minor 占绝大多数（混合口径）
	w.PF[612] = namedCount{Comm: "clickhouse", Value: 480}
	w.PFKeys = []uint32{612}

	if err := p.emit(w); err != nil {
		t.Fatalf("emit: %v", err)
	}
	// 恰 1 条契约事件，value 必须是 vmstat 差值 17 而非 500。
	if len(em.events) != 1 {
		t.Fatalf("应发 1 条 major fault 事件，实际 %d", len(em.events))
	}
	ev := em.events[0]
	if ev["kind"] != KindMajFlt {
		t.Fatalf("kind = %v", ev["kind"])
	}
	if v, _ := ev["value"].(float64); v != 17 {
		t.Fatalf("major_fault value 应为 pgmajfault 差值 17，got %v", ev["value"])
	}
	labels := em.artifacts[0].labels
	if labels["source"] != "proc-vmstat" || labels["degraded"] != true {
		t.Fatalf("major 事件必须标 source=proc-vmstat + degraded（系统级无 pid 归因）: %v", labels)
	}
	if em.artifacts[0].artifact["mode"] != "proc-vmstat" {
		t.Fatalf("mode 错误: %+v", em.artifacts[0].artifact)
	}
	// tracepoint 计数走本地记录 page_faults（非契约 kind），带归因与口径说明。
	var rec map[string]any
	for _, r := range em.records {
		if r["record"] == "page_faults" {
			rec = r
		}
	}
	if rec == nil {
		t.Fatalf("tracepoint 活跃且有计数时应发 page_faults 本地记录: %+v", em.records)
	}
	if rec["user_faults"] != uint64(500) {
		t.Fatalf("page_faults.user_faults 应为 500，got %v", rec["user_faults"])
	}
	note, _ := rec["note"].(string)
	if !strings.Contains(note, "major") || !strings.Contains(note, "memory.major_fault") {
		t.Fatalf("page_faults 记录必须写明口径归属: %q", note)
	}
	// 本地记录里绝不能出现 memory.major_fault kind 的事件冒名。
	for _, ev := range em.events {
		if ev["kind"] == KindMajFlt && ev["value"] != nil {
			if v, ok := ev["value"].(float64); ok && v == 500 {
				t.Fatalf("tracepoint 计数 500 被冒充为 major 事件: %+v", ev)
			}
		}
	}
}

// TestMajorFaultVMStatOnlyMode：tracepoint 缺失（arm64 等）→ 仅 vmstat 口径，
// major 照常发射且不发 page_faults 记录（模式由 pf_mode=vmstat-only 可见）。
func TestMajorFaultVMStatOnlyMode(t *testing.T) {
	em := &fakeEmitter{}
	p := newTestProbe(em)
	p.pfTrace = false

	w := newWindow()
	w.WindowStart = mustTime(t, "2026-12-12T00:00:00Z")
	w.WindowEnd = mustTime(t, "2026-12-12T00:00:15Z")
	w.MajFltDeltaOK = true
	w.MajFltDelta = 17

	if err := p.emit(w); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if len(em.events) != 1 {
		t.Fatalf("vmstat-only 应发 1 条 major 事件，实际 %d", len(em.events))
	}
	if v, _ := em.events[0]["value"].(float64); v != 17 {
		t.Fatalf("value = %v，want 17", em.events[0]["value"])
	}
	for _, r := range em.records {
		if r["record"] == "page_faults" {
			t.Fatalf("tracepoint 未挂载时不应发 page_faults 记录: %+v", r)
		}
	}
	// stats 必须可见模式与 vmstat 状态。
	var stats map[string]any
	for _, r := range em.records {
		if r["record"] == "vfs.stats" {
			stats = r
		}
	}
	if stats == nil || stats["pf_mode"] != "vmstat-only" || stats["vmstat_ok"] != true {
		t.Fatalf("stats 应带 pf_mode=vmstat-only/vmstat_ok=true: %+v", stats)
	}
}

// TestVMStatReconciliation 对账（#47 交付项）：fixture pgmajfault 序列经生产
// 路径 vmstatWindowDelta 逐窗取差并发射，累计发射值必须精确等于序列首尾差
// ——探针不重不漏。
func TestVMStatReconciliation(t *testing.T) {
	// fixture：基线 100，随后每窗末读数（含无增长窗）。
	reads := []uint64{117, 117, 150, 160}
	series := append([]uint64{100}, reads...)

	em := &fakeEmitter{}
	p := newTestProbe(em)
	idx := 0
	p.readVMStat = func() (uint64, error) {
		v := reads[idx] // Start 基线已单独设定，窗口读取从117 起
		idx++
		return v, nil
	}
	p.lastVMStat = series[0] // Start 基线
	p.vmstatBase = series[0]
	p.vmstatBaseOK = true

	var emitted float64
	base := mustTime(t, "2026-12-12T00:00:00Z")
	for i := range reads {
		w := newWindow()
		w.WindowStart = base.Add(time.Duration(i) * 15 * time.Second)
		w.WindowEnd = w.WindowStart.Add(15 * time.Second)
		w.MajFltDelta, w.MajFltDeltaOK = p.vmstatWindowDelta()
		if !w.MajFltDeltaOK {
			t.Fatalf("窗 %d vmstat 读取应成功", i)
		}
		if err := p.emit(w); err != nil {
			t.Fatalf("emit 窗 %d: %v", i, err)
		}
	}
	for _, ev := range em.events {
		if ev["kind"] == KindMajFlt {
			v, _ := ev["value"].(float64)
			emitted += v
		}
	}
	want := float64(series[len(series)-1] - series[0])
	if emitted != want {
		t.Fatalf("发射累计 %v ≠ pgmajfault 首尾差 %v（重/漏计）", emitted, want)
	}
	// 零增长窗不发事件（117→117）。
	if n := len(em.events); n != 3 {
		t.Fatalf("应发 3 条非零窗事件，got %d", n)
	}
}

// TestVMStatReadErrorVisible：vmstat 读取失败必须显式可见（probe.status
// vmstat-read-error）并返回 ok=false，绝不静默缺数、绝不发猜测值。
func TestVMStatReadErrorVisible(t *testing.T) {
	em := &fakeEmitter{}
	p := newTestProbe(em)
	p.readVMStat = func() (uint64, error) { return 0, errors.New("vmstat gone") }

	delta, ok := p.vmstatWindowDelta()
	if ok || delta != 0 {
		t.Fatalf("读取失败应 ok=false/delta=0: ok=%v delta=%d", ok, delta)
	}
	var found bool
	for _, r := range em.records {
		if r["record"] == "probe.status" && r["phase"] == "vmstat-read-error" {
			found = true
		}
	}
	if !found {
		t.Fatalf("读取失败必须发 probe.status vmstat-read-error: %+v", em.records)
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
	p.lastVMStat, _ = p.readVMStatBase() // Start 基线
	p.vmstatBase, p.vmstatBaseOK = p.lastVMStat, true

	d1, ok1 := p.vmstatWindowDelta()
	d2, ok2 := p.vmstatWindowDelta()
	d3, ok3 := p.vmstatWindowDelta()
	if !ok1 || !ok2 || !ok3 {
		t.Fatal("注入读取应全部成功")
	}
	if d1 != 17 || d2 != 0 || d3 != 33 {
		t.Fatalf("pgmajfault 差值错误: %d,%d,%d", d1, d2, d3)
	}
}

// ---- 窗口覆盖（矩阵对账回归，#47）----

// TestWindowChainCoversStartBurstStop 回归：Start 建基线 → 传感器/负载
// burst → 逐窗读取 → 停止前末窗 flush。burst 必须整段计入窗口差值，
// 发射累计 == 末读 − Start 基线（不重不漏），且 vfs.stats 暴露 vmstat_base
// 供对账脚本把分母对齐到探针存活期。
func TestWindowChainCoversStartBurstStop(t *testing.T) {
	// Start 基线 100；随后 burst（传感器冷启动式读盘）到 261；
	// 窗1 捕获 burst，窗2 平稳，末窗 flush 捕获停止前尾段到 294。
	seq := []uint64{100, 261, 285, 294}
	idx := 0
	em := &fakeEmitter{}
	p := newTestProbe(em)
	p.readVMStat = func() (uint64, error) {
		v := seq[idx]
		idx++
		return v, nil
	}

	// Start：基线读取（生产路径 readVMStatBase + 赋值）。
	base, err := p.readVMStatBase()
	if err != nil {
		t.Fatalf("Start 基线读取: %v", err)
	}
	p.lastVMStat, p.vmstatBase, p.vmstatBaseOK = base, base, true

	// burst 发生在 Start 之后、首窗之前（100 → 261，共 161）。
	windows := []window{}
	for i := 0; i < 3; i++ {
		w := newWindow()
		w.MajFltDelta, w.MajFltDeltaOK = p.vmstatWindowDelta()
		if !w.MajFltDeltaOK {
			t.Fatalf("窗 %d 读取应成功", i)
		}
		if err := p.emit(w); err != nil {
			t.Fatalf("emit 窗 %d: %v", i, err)
		}
		windows = append(windows, w)
	}
	if windows[0].MajFltDelta != 161 {
		t.Fatalf("首窗应整段捕获 burst 161，got %d（基线未在 Start 建立？）", windows[0].MajFltDelta)
	}
	var emitted float64
	for _, ev := range em.events {
		if ev["kind"] == KindMajFlt {
			v, _ := ev["value"].(float64)
			emitted += v
		}
	}
	if want := float64(seq[len(seq)-1] - seq[0]); emitted != want {
		t.Fatalf("发射累计 %v ≠ 末读−基线 %v（burst/尾段漏计）", emitted, want)
	}
	// vfs.stats 必须携带 Start 基线（对账分母对齐锚点）。
	var stats map[string]any
	for _, r := range em.records {
		if r["record"] == "vfs.stats" {
			stats = r // 逐窗覆盖，取任一即可（基线恒定）
		}
	}
	if stats == nil || stats["vmstat_base"] != uint64(100) {
		t.Fatalf("vfs.stats 应带 vmstat_base=100: %+v", stats)
	}
}

// TestVMStatBaselineRecoveryNoCumulativeDelta：Start 基线读取失败时，
// 首个成功读取必须补立基线（本窗 delta=0），绝不拿开机累计值冒充窗口差值；
// 随后窗口恢复正常差值。
func TestVMStatBaselineRecoveryNoCumulativeDelta(t *testing.T) {
	em := &fakeEmitter{}
	p := newTestProbe(em)
	reads := []uint64{500, 512}
	p.readVMStat = func() (uint64, error) {
		v := reads[0]
		reads = reads[1:]
		return v, nil
	}
	// Start 基线读取失败 → vmstatBaseOK=false（lastVMStat 停留在 0）。

	d1, ok1 := p.vmstatWindowDelta()
	if !ok1 || d1 != 0 {
		t.Fatalf("补立基线窗应 delta=0/ok=true（绝不能是累计值 500）: delta=%d ok=%v", d1, ok1)
	}
	if !p.vmstatBaseOK || p.vmstatBase != 500 {
		t.Fatalf("基线应补立为 500: base=%d ok=%v", p.vmstatBase, p.vmstatBaseOK)
	}
	var recovered bool
	for _, r := range em.records {
		if r["record"] == "probe.status" && r["phase"] == "vmstat-baseline-recovered" {
			recovered = true
		}
	}
	if !recovered {
		t.Fatalf("补立基线必须发 probe.status vmstat-baseline-recovered: %+v", em.records)
	}
	d2, ok2 := p.vmstatWindowDelta()
	if !ok2 || d2 != 12 {
		t.Fatalf("后续窗口应恢复正常差值 12: delta=%d ok=%v", d2, ok2)
	}
}

// TestVMStatChainUnbrokenAcrossReadFailure：读取失败不推进基线，下一次成功
// 读取把失败期并入窗口差值（链不断、不丢事件），失败窗显式 ok=false。
func TestVMStatChainUnbrokenAcrossReadFailure(t *testing.T) {
	em := &fakeEmitter{}
	p := newTestProbe(em)
	p.lastVMStat, p.vmstatBase, p.vmstatBaseOK = 100, 100, true
	step := 0
	p.readVMStat = func() (uint64, error) {
		step++
		switch step {
		case 1:
			return 0, errors.New("transient")
		case 2:
			return 130, nil
		}
		return 140, nil
	}

	d1, ok1 := p.vmstatWindowDelta()
	if ok1 || d1 != 0 {
		t.Fatalf("失败窗应 ok=false/delta=0: ok=%v delta=%d", ok1, d1)
	}
	d2, ok2 := p.vmstatWindowDelta()
	if !ok2 || d2 != 30 {
		t.Fatalf("失败期应并入下一窗（100→130=30）: delta=%d ok=%v", d2, ok2)
	}
	d3, ok3 := p.vmstatWindowDelta()
	if !ok3 || d3 != 10 {
		t.Fatalf("链应继续: delta=%d ok=%v", d3, ok3)
	}
}

// TestCloseStopsRunLoopWithFinalFlush：Close 不依赖 ctx 取消——经 stopCh 让
// run 循环做末窗 flush 后退出并被等待（runDone），绝不与资源拆除并发、绝不挂死。
func TestCloseStopsRunLoopWithFinalFlush(t *testing.T) {
	em := &fakeEmitter{}
	p := newTestProbe(em)
	p.stopCh = make(chan struct{})
	p.runDone = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.run(ctx)

	closed := make(chan error, 1)
	go func() { closed <- p.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close 挂死（run 循环未退出/末窗 flush 未完成）")
	}
	// 末窗 flush 在退出前被调用（objs 未装载时以 collect-error 可见）。
	var flushed bool
	for _, r := range em.records {
		if r["record"] == "probe.status" && r["phase"] == "collect-error" {
			if s, _ := r["reason"].(string); strings.Contains(s, "final flush") {
				flushed = true
			}
		}
	}
	if !flushed {
		t.Fatalf("退出前应尝试末窗 flush: %+v", em.records)
	}
	// 幂等：二次 Close 直接返回。
	if err := p.Close(); err != nil {
		t.Fatalf("二次 Close: %v", err)
	}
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
