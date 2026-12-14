package offcpu

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/ksym"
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

// ---- 内核阻塞栈符号化 ----

const stackKallsymsFixture = `
ffffffff81000000 T _text
ffffffff81001000 T do_idle
ffffffff81002000 T schedule
ffffffff81003000 T io_schedule
ffffffff81004000 T wait_on_page_bit
`

type ksymSource string

func (s ksymSource) ReadAll() ([]byte, error) { return []byte(s), nil }

func TestFoldKernelStack(t *testing.T) {
	tbl := ksym.NewSource(ksymSource(stackKallsymsFixture))
	// 栈图 ips[0] = 最内层帧（io_schedule → wait_on_page_bit 调用方向相反，
	// 此处按「叶子在前」构造），期望输出根在前（flamegraph folded 约定）。
	ips := []uint64{
		0xffffffff81003040, // io_schedule+0x40（叶子）
		0xffffffff81004010, // wait_on_page_bit+0x10
		0xffffffff81002008, // schedule+0x8
		0,                  // 栈尾
		0xffffffff81001000, // 不应被读取
	}
	got := foldKernelStack(tbl, ips)
	want := "do_idle_placeholder" // 占位，下行断言
	_ = want
	want = "schedule+0x8;wait_on_page_bit+0x10;io_schedule+0x40"
	if got != want {
		t.Fatalf("foldKernelStack = %q, want %q", got, want)
	}
	// 不可解析地址回退十六进制（不伪造符号）。
	// 低于全部符号的地址回退十六进制（符号表最小地址之下）。
	got2 := foldKernelStack(tbl, []uint64{0x1000, 0xffffffff81002000})
	if got2 != "schedule;0x1000" {
		t.Fatalf("hex 回退 = %q", got2)
	}
	if got3 := foldKernelStack(tbl, nil); got3 != "(no stack)" {
		t.Fatalf("空栈 = %q", got3)
	}
	// 相邻同帧合并（tracepoint 入口帧重复的常见情况）。
	got4 := foldKernelStack(tbl, []uint64{0xffffffff81002000, 0xffffffff81002000, 0xffffffff81001000})
	if got4 != "do_idle;schedule" {
		t.Fatalf("相邻同帧应合并 = %q", got4)
	}
}

func TestWaitClassName(t *testing.T) {
	cases := map[uint32]string{
		0: "unclassified", 1: "interruptible", 2: "uninterruptible",
		3: "killable", 4: "frozen", 5: "stopped", 6: "other",
	}
	for id, name := range cases {
		if waitClassName(id) != name {
			t.Errorf("waitClassName(%d) = %q, want %q", id, waitClassName(id), name)
		}
	}
	if waitClassName(99) != "unclassified" {
		t.Fatal("越界等待类应回退 unclassified（不臆造）")
	}
}

// ---- 阻塞栈 Top-K ----

func TestTopStacks(t *testing.T) {
	all := []stackAgg{
		{PID: 1, Stack: "a;b", TotalNS: 100},
		{PID: 2, Stack: "c;d", TotalNS: 900},
		{PID: 3, Stack: "e;f", TotalNS: 300},
	}
	top := topStacks(all, 2)
	if len(top) != 2 || top[0].PID != 2 || top[1].PID != 3 {
		t.Fatalf("topStacks = %+v", top)
	}
	// 不足 k 全量返回（原序）。
	if got := topStacks(all[:1], 5); len(got) != 1 {
		t.Fatalf("不足 k 应全量: %+v", got)
	}
	if got := topStacks(all, 0); len(got) != 3 {
		t.Fatalf("k<=0 应原样返回: %+v", got)
	}
}

// ---- offcpu.stacks 发射形态 ----

func TestEmitStacks(t *testing.T) {
	em := &fakeEmitter{}
	p := &Probe{em: em, interval: defaultInterval, threshold: defaultThreshold,
		agentID: "node-1", reclaimActive: true}

	w := newWindow()
	w.WindowStart = mustTime(t, "2026-12-13T00:00:00Z")
	w.WindowEnd = mustTime(t, "2026-12-13T00:00:15Z")
	w.StackOK = 42
	w.StackErr = 2
	w.Stacks = []stackAgg{
		{PID: 7, Comm: "postgres", WaitClass: 2, Count: 5, TotalNS: 500000000,
			MaxNS: 200000000, Stack: "schedule;io_schedule"},
		{PID: 8, Comm: "nginx", WaitClass: 1, Count: 9, TotalNS: 900000000,
			MaxNS: 300000000, Stack: "schedule;pipe_read"},
	}
	p.emit(w)

	var stacksRec map[string]any
	for _, r := range em.records {
		if r["record"] == "offcpu.stacks" {
			stacksRec = r
		}
	}
	if stacksRec == nil {
		t.Fatalf("应发 offcpu.stacks: %v", em.records)
	}
	// 验收 3 口径：artifact_ref / 制品字节数 / 实际窗口时长 / 丢失计数。
	for _, f := range []string{"artifact_ref", "artifact_bytes", "window_s", "stack_loss", "stack_captured"} {
		if _, ok := stacksRec[f]; !ok {
			t.Fatalf("offcpu.stacks 缺少字段 %q: %v", f, stacksRec)
		}
	}
	if stacksRec["stack_captured"] != uint64(42) || stacksRec["stack_loss"] != uint64(2) {
		t.Fatalf("栈计数错误: %v", stacksRec)
	}
	if stacksRec["reclaim_note"] == "" || stacksRec["reclaim_note"] == nil {
		t.Fatal("reclaim_note 必须如实标注归因边界")
	}
	// Top-K 按 total_ns 降序（nginx 900ms 在前），并截断到 stackTopK。
	entries := stacksRec["stacks"].([]map[string]any)
	if len(entries) != 2 || entries[0]["comm"] != "nginx" || entries[1]["comm"] != "postgres" {
		t.Fatalf("stacks 条目错误: %+v", entries)
	}
	if entries[0]["wait_class"] != "interruptible" || entries[1]["wait_class"] != "uninterruptible" {
		t.Fatalf("wait_class 分级错误: %+v", entries)
	}
	if entries[0]["stack"] != "schedule;pipe_read" {
		t.Fatalf("stack 字段错误: %+v", entries[0])
	}
	folded := stacksRec["folded"].(string)
	if !strings.Contains(folded, "nginx;schedule;pipe_read 9\n") {
		t.Fatalf("folded 文本错误: %q", folded)
	}
	if stacksRec["artifact_bytes"].(int) != len(folded) {
		t.Fatalf("artifact_bytes 应等于 folded 字节数")
	}
}

func TestEmitStatsWaitClasses(t *testing.T) {
	em := &fakeEmitter{}
	p := &Probe{em: em, interval: defaultInterval, threshold: defaultThreshold, agentID: "n"}
	w := newWindow()
	w.WaitNs[1] = 1000
	w.WaitCnt[1] = 3
	w.WaitNs[2] = 2000
	w.WaitCnt[2] = 4
	p.emit(w)
	stats := em.records[0]
	wn := stats["wait_ns"].(map[string]uint64)
	wc := stats["wait_count"].(map[string]uint64)
	if wn["interruptible"] != 1000 || wn["uninterruptible"] != 2000 {
		t.Fatalf("wait_ns 错误: %v", wn)
	}
	if wc["interruptible"] != 3 || wc["uninterruptible"] != 4 {
		t.Fatalf("wait_count 错误: %v", wc)
	}
	if _, ok := stats["stack_capture_enabled"]; !ok {
		t.Fatal("stats 应标注 stack_capture_enabled")
	}
}

// ---- 回退链状态发射时序（矩阵回归 run 49121871966） ----
//
// 矩阵 harness（manage 仓 scripts/ci/ebpf-kernel-matrix.sh phase_of）取该探针
// **首个** probe.status 的相位判终态（started/failed/skipped）。degraded 若
// 在 Start 内先于 runner 的 started 发出，即被误判「窗口内状态缺失」。
// 本组用例锁死：Start 内零 probe.status；降级原因在 started 之后经
// flushPendingDegraded 发射；两步加载失败 → 结构化 error（runner 发 failed）。

// stubLink 只需 Close（link.Link 带 isLink() 不可外实现，接缝用 io.Closer）。
type stubLink struct{}

func (stubLink) Close() error { return nil }

// swapSeams 替换加载/挂载注入点并在测试结束时恢复。
func swapSeams(t *testing.T, full, nostack func(any, *ebpf.CollectionOptions) error) {
	t.Helper()
	oFull, oNS, oAttach, oPut := loadFullObj, loadNoStackObj, attachSwitch, putThreshold
	t.Cleanup(func() {
		loadFullObj, loadNoStackObj, attachSwitch, putThreshold = oFull, oNS, oAttach, oPut
	})
	loadFullObj = full
	loadNoStackObj = nostack
	attachSwitch = func(prog *ebpf.Program) (io.Closer, error) { return stubLink{}, nil }
	putThreshold = func(m *ebpf.Map, ns uint64) error { return nil }
}

// offcpuPhases 按发射顺序取 offcpu 的 probe.status 相位（镜像 harness phase_of）。
func offcpuPhases(em *fakeEmitter) []string {
	var out []string
	for _, r := range em.records {
		if r["record"] == "probe.status" && r["probe"] == Name {
			out = append(out, r["phase"].(string))
		}
	}
	return out
}

func TestStartEmitsNoStatusPrimaryOK(t *testing.T) {
	swapSeams(t,
		func(obj any, opts *ebpf.CollectionOptions) error { return nil },
		func(obj any, opts *ebpf.CollectionOptions) error {
			t.Fatal("主对象成功时不应触发无栈回退")
			return nil
		})
	em := &fakeEmitter{}
	p := New(em, defaultInterval, defaultThreshold, "n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := p.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer p.Close()
	// Start 内绝不发 probe.status（started 由 runner 在返回后首发）。
	if ph := offcpuPhases(em); len(ph) != 0 {
		t.Fatalf("Start 内不应有 probe.status，实际相位序列: %v", ph)
	}
	p.mu.Lock()
	pending := p.pendingDegraded
	p.mu.Unlock()
	if pending != "" {
		t.Fatalf("主对象成功不应有待发降级原因: %q", pending)
	}
}

func TestFallbackDegradedAfterStarted(t *testing.T) {
	swapSeams(t,
		func(obj any, opts *ebpf.CollectionOptions) error {
			return errors.New("stackmap create: permission denied (simulated)")
		},
		func(obj any, opts *ebpf.CollectionOptions) error { return nil })
	em := &fakeEmitter{}
	p := New(em, defaultInterval, defaultThreshold, "n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := p.Start(ctx); err != nil {
		t.Fatalf("回退成功应返回 nil: %v", err)
	}
	defer p.Close()

	// Start 阶段：零状态记录，降级原因仅挂起（绝不先于 started 发出）。
	if ph := offcpuPhases(em); len(ph) != 0 {
		t.Fatalf("Start 内不应有 probe.status，实际: %v", ph)
	}
	p.mu.Lock()
	pending := p.pendingDegraded
	p.mu.Unlock()
	if !strings.Contains(pending, "kernel stack capture unsupported") {
		t.Fatalf("待发降级原因错误: %q", pending)
	}

	// 模拟 runner：started 首发 → 首个聚合窗口 flush 降级原因。
	_ = em.EmitSensorRecord("probe.status", map[string]any{"probe": Name, "phase": "started"})
	p.flushPendingDegraded()
	ph := offcpuPhases(em)
	if len(ph) != 2 || ph[0] != "started" || ph[1] != "degraded" {
		t.Fatalf("相位序列必须是 [started degraded]（harness 取首个判终态），实际: %v", ph)
	}
	// 幂等：重复 flush 不再发。
	p.flushPendingDegraded()
	if got := len(offcpuPhases(em)); got != 2 {
		t.Fatalf("flush 应幂等，实际相位数: %d", got)
	}

	// #65：无栈变体下每个窗口 stats 都带 stack_quality=unsupported + 原因，
	// 且不发射 offcpu.stacks（无栈可报就不报，绝不伪造栈内容）。
	p.emit(newWindow())
	stats := lastRecord(em, "offcpu.stats")
	if stats == nil {
		t.Fatal("应发 offcpu.stats")
	}
	if stats["stack_quality"] != features.QualityUnsupported {
		t.Fatalf("stack_quality = %v, want %s", stats["stack_quality"], features.QualityUnsupported)
	}
	if reason, _ := stats["stack_reason"].(string); !strings.Contains(reason, "kernel stack capture unsupported") {
		t.Fatalf("stack_reason 应带原始加载失败原因: %q", reason)
	}
	if stats["stack_capture_enabled"] != false {
		t.Fatalf("stack_capture_enabled = %v, want false", stats["stack_capture_enabled"])
	}
	if rec := lastRecord(em, "offcpu.stacks"); rec != nil {
		t.Fatalf("无栈内核不得发射 offcpu.stacks（不伪造栈）: %+v", rec)
	}
}

// lastRecord 按发射顺序取最后一条指定名的记录；不存在返回 nil。
func lastRecord(em *fakeEmitter, name string) map[string]any {
	var out map[string]any
	for _, r := range em.records {
		if r["record"] == name {
			out = r
		}
	}
	return out
}

// TestEmitStatsStackQualityValid 有栈（正常加载）时 stack_quality=valid、
// stack_reason 为空——标注只在真降级时出现，不给正常路径加噪音。
func TestEmitStatsStackQualityValid(t *testing.T) {
	em := &fakeEmitter{}
	p := &Probe{em: em, interval: defaultInterval, threshold: defaultThreshold, agentID: "n", stacksOn: true}
	p.emit(newWindow())
	stats := lastRecord(em, "offcpu.stats")
	if stats == nil {
		t.Fatal("应发 offcpu.stats")
	}
	if stats["stack_quality"] != features.QualityValid {
		t.Fatalf("stack_quality = %v, want %s", stats["stack_quality"], features.QualityValid)
	}
	if reason, _ := stats["stack_reason"].(string); reason != "" {
		t.Fatalf("valid 时 stack_reason 应为空, got %q", reason)
	}
	if stats["stack_capture_enabled"] != true {
		t.Fatalf("stack_capture_enabled = %v, want true", stats["stack_capture_enabled"])
	}
}

func TestBothLoadsFailStructured(t *testing.T) {
	swapSeams(t,
		func(obj any, opts *ebpf.CollectionOptions) error { return errors.New("primary boom") },
		func(obj any, opts *ebpf.CollectionOptions) error { return errors.New("fallback boom") })
	em := &fakeEmitter{}
	p := New(em, defaultInterval, defaultThreshold, "n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err := p.Start(ctx)
	if err == nil {
		t.Fatal("两步加载都失败必须返回错误（runner 发 failed），绝不静默")
	}
	// 双重原因都要带上（结构化 failed 的 reason 可诊断）。
	if !strings.Contains(err.Error(), "primary boom") || !strings.Contains(err.Error(), "fallback boom") {
		t.Fatalf("错误应含主对象与回退双重原因: %v", err)
	}
	if ph := offcpuPhases(em); len(ph) != 0 {
		t.Fatalf("失败路径也不应在 Start 内发状态（runner 统一发 failed）: %v", ph)
	}
}

// ---- #61 容器富化（fixture enricher） ----

// fixtureEnricher 是容器富化假件：只解析显式登记的 pid。
type fixtureEnricher map[uint32]map[string]any

func (f fixtureEnricher) Labels(pid uint32) map[string]any { return f[pid] }

// offcpuContainerFixture 返回 pid 4242 的容器标签（与 internal/cri 同键名）。
func offcpuContainerFixture() fixtureEnricher {
	return fixtureEnricher{4242: {
		"container_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"namespace":    "prod",
		"pod_name":     "web-7f9d",
		"pod_uid":      "11111111-2222-3333-4444-555555555555",
	}}
}

// TestEmitStacksContainerLabels offcpu.stacks 条目按各自 pid 落容器标签。
func TestEmitStacksContainerLabels(t *testing.T) {
	em := &fakeEmitter{}
	p := &Probe{em: em, interval: defaultInterval, threshold: defaultThreshold, agentID: "n", stacksOn: true}
	p.SetContainerEnricher(offcpuContainerFixture())

	w := newWindow()
	w.WindowStart = mustTime(t, "2026-12-12T00:00:00Z")
	w.WindowEnd = mustTime(t, "2026-12-12T00:00:15Z")
	w.StackOK = 2
	w.Stacks = []stackAgg{
		{PID: 4242, Comm: "postgres", WaitClass: 2, Count: 3, TotalNS: 900, Stack: "schedule;io_schedule"},
		{PID: 7, Comm: "kworker", WaitClass: 2, Count: 1, TotalNS: 100, Stack: "schedule"},
	}
	p.emit(w)

	rec := lastRecord(em, "offcpu.stacks")
	if rec == nil {
		t.Fatal("应发射 offcpu.stacks")
	}
	entries, ok := rec["stacks"].([]map[string]any)
	if !ok || len(entries) != 2 {
		t.Fatalf("stacks 形态错误: %v", rec["stacks"])
	}
	if entries[0]["container_id"] == nil || entries[0]["namespace"] != "prod" {
		t.Fatalf("可解析条目缺少容器标签: %v", entries[0])
	}
	// 未解析的宿主 pid → 条目仍在，但不合入容器键（绝不猜）。
	if _, ok := entries[1]["container_id"]; ok {
		t.Fatalf("未解析条目不得合入容器标签: %v", entries[1])
	}

	// 富化器缺席：条目照常产出，容器键整体缺席。
	em2 := &fakeEmitter{}
	p2 := &Probe{em: em2, interval: defaultInterval, threshold: defaultThreshold, agentID: "n", stacksOn: true}
	w2 := newWindow()
	w2.WindowStart = w.WindowStart
	w2.WindowEnd = w.WindowEnd
	w2.StackOK = 1
	w2.Stacks = []stackAgg{{PID: 4242, Comm: "postgres", Count: 1, Stack: "schedule"}}
	p2.emit(w2)
	rec2 := lastRecord(em2, "offcpu.stacks")
	entries2 := rec2["stacks"].([]map[string]any)
	if entries2[0]["container_id"] != nil {
		t.Fatalf("富化器缺席不得出现容器键: %v", entries2[0])
	}
	if entries2[0]["pid"] != uint32(4242) {
		t.Fatalf("pid 与富化无关，应保留: %v", entries2[0])
	}
}
