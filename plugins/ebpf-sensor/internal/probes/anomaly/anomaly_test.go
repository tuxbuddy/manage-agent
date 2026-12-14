package anomaly

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
)

// fakeEmitter 捕获探针发射的事件与本地记录。
type fakeEmitter struct {
	events  []capturedEvent
	records []map[string]any
}

type capturedEvent struct {
	kind  string
	value float64
	opts  bpfevent.EventOptions
}

func (f *fakeEmitter) EmitEvent(kind string, value float64, opts bpfevent.EventOptions) error {
	f.events = append(f.events, capturedEvent{kind: kind, value: value, opts: opts})
	return nil
}

func (f *fakeEmitter) EmitHistogramBatch(string, []byte, bpfevent.EventOptions, map[string]any) error {
	return nil
}

func (f *fakeEmitter) EmitEventArtifactBatch(string, float64, bpfevent.EventOptions, string, map[string]any) error {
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

// fakeEnricher 是 ContainerEnricher 的测试假件（按 pid 返回容器标签）。
type fakeEnricher map[uint32]map[string]any

func (f fakeEnricher) Labels(pid uint32) map[string]any { return f[pid] }

// encodeEvent 构造与 C 侧 struct kernel_anomaly_event 布局一致的原始样本。
func encodeEvent(t *testing.T, evt Event) []byte {
	t.Helper()
	raw := make([]byte, eventSize)
	bo := binary.LittleEndian
	bo.PutUint64(raw[0:8], evt.TsNS)
	bo.PutUint32(raw[8:12], evt.Type)
	bo.PutUint32(raw[12:16], evt.Pid)
	bo.PutUint32(raw[16:20], evt.Cpu)
	copy(raw[24:40], evt.Comm)
	return raw
}

// TestDecodeEventLayout 校验事件解码与 golden 形态（与 C 结构逐字段对应）。
func TestDecodeEventLayout(t *testing.T) {
	evt := Event{TsNS: 987654321, Type: typeHungTask, Pid: 4242, Cpu: 3, Comm: "jbd2/sda1-8"}
	got, err := decodeEvent(encodeEvent(t, evt))
	if err != nil {
		t.Fatalf("decodeEvent: %v", err)
	}
	if got != evt {
		t.Fatalf("往返不一致: %+v vs %+v", got, evt)
	}
	// 长度漂移必须显式报错（C 结构漂移不允许静默错位）。
	if _, err := decodeEvent(make([]byte, eventSize-1)); err == nil {
		t.Fatal("长度漂移应报错")
	}
	// comm NUL 截断。
	raw := encodeEvent(t, Event{Type: typeSoftlockup, Comm: "x"})
	copy(raw[24:40], []byte("stress\x00ng"))
	got, err = decodeEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Comm != "stress" {
		t.Fatalf("comm 应 NUL 截断，got %q", got.Comm)
	}
}

// TestPlanHungTaskDegradation 是 hungtask 源的降级矩阵（纯函数）：
// sysctl 缺失/禁用/异常 → 不挂载且给出结构化原因；正常值 → 尝试挂载。
func TestPlanHungTaskDegradation(t *testing.T) {
	cases := []struct {
		name        string
		content     string
		err         error
		wantTry     bool
		wantTimeout int
		wantSub     string
	}{
		{name: "检测器启用（120s）", content: "120\n", wantTry: true, wantTimeout: 120},
		{name: "管理员禁用（0）", content: "0\n", wantTry: false, wantSub: "已被禁用"},
		{name: "sysctl 缺失（未编译检测器）", err: errors.New("no such file"), wantTry: false, wantSub: "CONFIG_DETECT_HUNG_TASK"},
		{name: "非数值内容", content: "garbage", wantTry: false, wantSub: "解析失败"},
		{name: "负值", content: "-5", wantTry: false, wantSub: "解析失败"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			try, to, reason := planHungTask([]byte(tc.content), tc.err)
			if try != tc.wantTry {
				t.Fatalf("try = %v, want %v", try, tc.wantTry)
			}
			if tc.wantTry && to != tc.wantTimeout {
				t.Fatalf("timeout = %d, want %d", to, tc.wantTimeout)
			}
			if !tc.wantTry && (reason == "" || !strings.Contains(reason, tc.wantSub)) {
				t.Fatalf("reason = %q, 应包含 %q", reason, tc.wantSub)
			}
			if tc.wantTry && reason != "" {
				t.Fatalf("可用时不应有降级原因: %q", reason)
			}
		})
	}
}

// TestSourcePlanUsable 是两源组合的降级矩阵：任一源可用探针即可运行，
// 皆失则 Start 结构化失败（绝不空转）。
func TestSourcePlanUsable(t *testing.T) {
	cases := []struct {
		name string
		s    sourcePlan
		want bool
	}{
		{"双源可用", sourcePlan{true, true}, true},
		{"仅 hungtask（无 BTF/fentry 内核）", sourcePlan{true, false}, true},
		{"仅 softlockup（hung_task 未编译/禁用）", sourcePlan{false, true}, true},
		{"双源皆失", sourcePlan{false, false}, false},
	}
	for _, tc := range cases {
		if got := tc.s.usable(); got != tc.want {
			t.Errorf("%s: usable = %v, want %v", tc.name, got, tc.want)
		}
	}
	if onOff(true) != "attached" || onOff(false) != "unsupported" {
		t.Fatalf("onOff 文案漂移: %q %q", onOff(true), onOff(false))
	}
}

// TestParseTgidStatus 校验 /proc/<tid>/status 的 Tgid 解析（被卡任务可能
// 只是线程，stat 首字段是 tid——必须读 status 的 Tgid 行）。
func TestParseTgidStatus(t *testing.T) {
	const fixture = "Name:\tjbd2/sda1-8\nTgid:\t\t912\nPid:\t\t913\nPPid:\t\t2\n"
	got, ok := parseTgidStatus(fixture)
	if !ok || got != 912 {
		t.Fatalf("parseTgidStatus = (%d, %v), want (912, true)", got, ok)
	}
	// 无 Tgid 行（如非 Linux /proc 形态）→ 不可解析，绝不猜测。
	if _, ok := parseTgidStatus("Name:\tfoo\nPid:\t1\n"); ok {
		t.Fatal("缺 Tgid 行应返回 false")
	}
	if _, ok := parseTgidStatus("Tgid:\tabc\n"); ok {
		t.Fatal("非数值 Tgid 应返回 false")
	}
}

// TestHandleEventContract 校验两契约事件：kind/value=1/标签（detector、
// 容器归属、tgid 补全、best-effort 归因）且整体过 bpf-event/v1 校验。
func TestHandleEventContract(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-b1")
	// 注入确定性的 tid→tgid 补全（真实实现读 /proc，macOS CI 无 /proc）。
	p.tgidOf = func(tid uint32) (uint32, bool) {
		if tid == 4242 {
			return 4200, true
		}
		return 0, false
	}
	p.SetContainerEnricher(fakeEnricher{
		4242: map[string]any{"container_id": "abc123", "namespace": "kube-system"},
		7777: map[string]any{"container_id": "def456"},
	})

	// hungtask：被卡线程（tid=4242，tgid=4200，容器可解析）。
	p.handleEvent(encodeEvent(t, Event{
		TsNS: 1, Type: typeHungTask, Pid: 4242, Cpu: 1, Comm: "kworker/0:1",
	}))
	// hungtask：tgid 补全失败（任务已消失）→ 缺省 tgid + unresolved。
	p.handleEvent(encodeEvent(t, Event{
		TsNS: 2, Type: typeHungTask, Pid: 9999, Cpu: 2, Comm: "gone",
	}))
	// softlockup：当前任务 tgid=7777，容器可解析。
	p.handleEvent(encodeEvent(t, Event{
		TsNS: 3, Type: typeSoftlockup, Pid: 7777, Cpu: 3, Comm: "stress-ng",
	}))
	// 未知类型 → 结构化 decode-error 记录，不发事件。
	p.handleEvent(encodeEvent(t, Event{TsNS: 4, Type: 9, Pid: 1}))

	if len(fe.events) != 3 {
		t.Fatalf("应发射 3 条契约事件，got %d", len(fe.events))
	}

	// hungtask #1：完整归属。
	e := fe.events[0]
	if e.kind != KindHungTask || e.value != 1 {
		t.Fatalf("hungtask 事件 = (%s, %v), want (%s, 1)", e.kind, e.value, KindHungTask)
	}
	lbl := e.opts.Labels
	if lbl["detector"] != "hung_task" || lbl["pid"] != uint32(4242) ||
		lbl["comm"] != "kworker/0:1" || lbl["cpu"] != uint32(1) {
		t.Fatalf("hungtask 标签不完整: %v", lbl)
	}
	if lbl["tgid"] != uint32(4200) || lbl["enrichment"] != "procfs" {
		t.Fatalf("tgid 补全失败: tgid=%v enrichment=%v", lbl["tgid"], lbl["enrichment"])
	}
	if lbl["container_id"] != "abc123" || lbl["namespace"] != "kube-system" {
		t.Fatalf("被卡任务容器归属缺失: %v", lbl)
	}
	assertEventValid(t, e)

	// hungtask #2：tgid 缺省 + unresolved（绝不把 tid 冒充 tgid）。
	e2 := fe.events[1]
	if _, ok := e2.opts.Labels["tgid"]; ok {
		t.Fatalf("tgid 补全失败时不得编造 tgid: %v", e2.opts.Labels)
	}
	if e2.opts.Labels["enrichment"] != "unresolved" {
		t.Fatalf("enrichment 应为 unresolved: %v", e2.opts.Labels)
	}
	assertEventValid(t, e2)

	// softlockup：best-effort 归因 + 容器归属（按 tgid）。
	e3 := fe.events[2]
	if e3.kind != KindSoftlockup || e3.value != 1 {
		t.Fatalf("softlockup 事件 = (%s, %v)", e3.kind, e3.value)
	}
	if e3.opts.Labels["detector"] != "softlockup" ||
		e3.opts.Labels["attribution"] != "best-effort" ||
		e3.opts.Labels["enrichment"] != "kernel" {
		t.Fatalf("softlockup 归因标签错误: %v", e3.opts.Labels)
	}
	if e3.opts.Labels["container_id"] != "def456" {
		t.Fatalf("softlockup 容器归属缺失: %v", e3.opts.Labels)
	}
	assertEventValid(t, e3)

	// 未知类型只留结构化记录。
	var sawErr bool
	for _, r := range fe.records {
		if r["record"] == "probe.status" && r["phase"] == "event-decode-error" {
			sawErr = true
			if reason, _ := r["reason"].(string); !strings.Contains(reason, "9") {
				t.Fatalf("错误原因应含未知类型号: %q", reason)
			}
		}
	}
	if !sawErr {
		t.Fatalf("未知类型应发 event-decode-error 记录: %+v", fe.records)
	}
}

// assertEventValid 用共享校验器把关（与真实 emit.Emitter 同一条规则）。
func assertEventValid(t *testing.T, e capturedEvent) {
	t.Helper()
	ev, err := bpfevent.NewEvent(e.kind, e.value, "2026-12-15T00:00:00Z", e.opts)
	if err != nil {
		t.Fatalf("构造 %s 事件失败: %v", e.kind, err)
	}
	if err := bpfevent.ValidateEventMap(ev); err != nil {
		t.Fatalf("%s 事件未过契约校验: %v", e.kind, err)
	}
}

// TestHandleEventWithoutEnricher 富化器缺席：事件照常产出，容器键一个不合入
// （降级不崩，绝不猜测）。
func TestHandleEventWithoutEnricher(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-b1")
	p.tgidOf = func(uint32) (uint32, bool) { return 0, false }

	p.handleEvent(encodeEvent(t, Event{TsNS: 1, Type: typeHungTask, Pid: 10, Comm: "init"}))

	if len(fe.events) != 1 {
		t.Fatalf("应发射 1 条事件，got %d", len(fe.events))
	}
	lbl := fe.events[0].opts.Labels
	for _, k := range []string{"container_id", "namespace", "pod_name"} {
		if _, ok := lbl[k]; ok {
			t.Fatalf("富化器缺席不得出现容器键 %s: %v", k, lbl)
		}
	}
	if lbl["quality"] != features.QualityValid {
		t.Fatalf("quality = %v", lbl["quality"])
	}
}

// TestCheckDecision 校验能力决策：bpf/tracepoint/ringbuf 缺任一即禁用，
// fentry 不在门禁（softlockup 子路径缺失只降级不阻断）。
func TestCheckDecision(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 0, "agent-b1")

	ok := features.Report{Checks: []features.Check{
		{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: features.CheckTracepoint, OK: true, Detail: "ok"},
		{Name: features.CheckRingbuf, OK: true, Detail: "ok"},
	}}
	if dec := p.Check(ok); !dec.Enabled || dec.Transport != features.TransportRingbuf {
		t.Fatalf("全能力可用应启用: %+v", dec)
	}

	bad := ok
	bad.Checks = []features.Check{
		{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: features.CheckTracepoint, OK: false, Detail: "denied"},
		{Name: features.CheckRingbuf, OK: true, Detail: "ok"},
	}
	if dec := p.Check(bad); dec.Enabled || !strings.Contains(dec.Reason, features.CheckTracepoint) {
		t.Fatalf("tracepoint 缺失应禁用并给原因: %+v", dec)
	}
}

// noopEmitter 满足 probes.Emitter（SpecForBudget 构造用）。
type noopEmitter struct{}

func (noopEmitter) EmitEvent(string, float64, bpfevent.EventOptions) error { return nil }
func (noopEmitter) EmitHistogramBatch(string, []byte, bpfevent.EventOptions, map[string]any) error {
	return nil
}
func (noopEmitter) EmitEventArtifactBatch(string, float64, bpfevent.EventOptions, string, map[string]any) error {
	return nil
}
func (noopEmitter) EmitSensorRecord(string, map[string]any) error { return nil }

// TestSpecForBudget 校验预算核算可取到 CollectionSpec（#14 护栏输入）。
func TestSpecForBudget(t *testing.T) {
	p := New(noopEmitter{}, 15*time.Second, "test")
	spec, err := p.SpecForBudget()
	if err != nil {
		t.Fatalf("SpecForBudget: %v", err)
	}
	if len(spec.Maps) == 0 || len(spec.Programs) == 0 {
		t.Fatalf("CollectionSpec 应含 map 与 program: maps=%d progs=%d",
			len(spec.Maps), len(spec.Programs))
	}
	if spec.Programs["fentry_add_taint"] == nil || spec.Programs["tp_sched_process_hang"] == nil {
		t.Fatal("两事件源程序都应进 CollectionSpec")
	}
}

// TestEventIsProbeInterface 断言探针满足公共契约（编译期检查的运行时兜底）。
func TestEventIsProbeInterface(t *testing.T) {
	var _ probes.Probe = New(noopEmitter{}, 0, "")
	var _ probes.BudgetSpecProvider = New(noopEmitter{}, 0, "")
}
