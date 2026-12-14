package oom

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
)

// fakeEmitter 捕获探针发射的全部记录。
type fakeEmitter struct {
	events  []map[string]any
	records []map[string]any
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

// encodeEvent 构造与 C 侧 oom_probe_event 布局一致的原始样本。
func encodeEvent(t *testing.T, evt ProbeEvent) []byte {
	t.Helper()
	raw := make([]byte, probeEventSize)
	bo := binary.LittleEndian
	bo.PutUint64(raw[0:8], evt.TsNS)
	bo.PutUint32(raw[8:12], evt.Type)
	bo.PutUint32(raw[12:16], evt.Pid)
	bo.PutUint32(raw[16:20], evt.Tgid)
	bo.PutUint32(raw[20:24], evt.TrigPid)
	bo.PutUint32(raw[24:28], evt.ExitCode)
	raw[28] = evt.Signal
	raw[29] = evt.Core
	raw[30] = evt.Abnormal
	copy(raw[32:48], evt.Comm)
	copy(raw[48:64], evt.TrigComm)
	bo.PutUint64(raw[64:72], evt.CgroupID)
	return raw
}

// TestDecodeProbeEventLayout 校验统一事件载荷解码（OOM 与异常退出）。
func TestDecodeProbeEventLayout(t *testing.T) {
	oom := ProbeEvent{
		TsNS: 1000, Type: 1, Pid: 4242, Tgid: 0, TrigPid: 404,
		TrigComm: "alloc-runner", CgroupID: 0xdeadbeef,
	}
	got, err := decodeProbeEvent(encodeEvent(t, oom))
	if err != nil {
		t.Fatalf("decodeProbeEvent: %v", err)
	}
	if got != oom {
		t.Fatalf("OOM 事件往返不一致: %+v vs %+v", got, oom)
	}

	exit := ProbeEvent{
		TsNS: 2000, Type: 2, Pid: 4243, Tgid: 4240, ExitCode: 42 << 8,
		Signal: 0, Core: 0, Abnormal: 1, Comm: "sh",
	}
	got, err = decodeProbeEvent(encodeEvent(t, exit))
	if err != nil {
		t.Fatal(err)
	}
	if got != exit {
		t.Fatalf("退出事件往返不一致: %+v vs %+v", got, exit)
	}
	if got.ExitCode>>8 != 42 {
		t.Fatalf("exit_status 应为 42，got %d", got.ExitCode>>8)
	}

	if _, err := decodeProbeEvent(make([]byte, probeEventSize+1)); err == nil {
		t.Fatal("长度漂移应报错")
	}
}

// TestHandleEventOOM 与黄金向量 memory_oom_ok 对齐：value=1 + pid/comm 标签。
func TestHandleEventOOM(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-o1")

	// victim 已消失：enrichment=unresolved，comm 为内核已知值（此处空）。
	raw := encodeEvent(t, ProbeEvent{Type: 1, Pid: 4242, TrigPid: 404, TrigComm: "alloc-runner", CgroupID: 7})
	p.handleEvent(raw)

	if len(fe.events) != 1 {
		t.Fatalf("应发射 1 条 memory.oom 事件，got %d", len(fe.events))
	}
	ev := fe.events[0]
	if err := bpfevent.ValidateEventMap(ev); err != nil {
		t.Fatalf("memory.oom 事件未通过契约校验: %v", err)
	}
	if ev["kind"] != "memory.oom" || ev["unit"] != "count" {
		t.Fatalf("kind/unit 错误: %v/%v", ev["kind"], ev["unit"])
	}
	if v, ok := ev["value"].(float64); !ok || v != 1 {
		t.Fatalf("value 应为 1，got %v", ev["value"])
	}
	labels := ev["labels"].(map[string]any)
	if labels["pid"] != uint32(4242) {
		t.Fatalf("labels.pid 应为 4242，got %v", labels["pid"])
	}
	if labels["trigger_pid"] != uint32(404) || labels["trigger_comm"] != "alloc-runner" {
		t.Fatalf("触发者字段错误: %v", labels)
	}
	if labels["scope"] != "unknown" {
		t.Fatalf("scope 尚未区分 memcg/global，应如实为 unknown")
	}
}

// TestHandleEventExit 校验异常退出本地记录与字段语义。
func TestHandleEventExit(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-o1")

	// sh -c 'exit 42'：exit_code = 42<<8，signal=0。
	raw := encodeEvent(t, ProbeEvent{Type: 2, Pid: 4243, Tgid: 4240, ExitCode: 42 << 8, Comm: "sh"})
	p.handleEvent(raw)

	// SIGKILL：exit_code = 9，signal=9。
	raw2 := encodeEvent(t, ProbeEvent{Type: 2, Pid: 4244, Tgid: 4241, ExitCode: 9, Signal: 9, Abnormal: 1, Comm: "nginx"})
	p.handleEvent(raw2)

	if len(fe.events) != 0 {
		t.Fatalf("proc.exit 不是契约事件，不应出现在 events 中")
	}
	var exits []map[string]any
	for _, r := range fe.records {
		if r["record"] == "proc.exit" {
			exits = append(exits, r)
		}
	}
	if len(exits) != 2 {
		t.Fatalf("应有 2 条 proc.exit 记录，got %d", len(exits))
	}
	if exits[0]["exit_status"] != uint32(42) || exits[0]["signal"] != uint8(0) {
		t.Fatalf("exit 42 解析错误: %v", exits[0])
	}
	if exits[1]["signal"] != uint8(9) || exits[1]["comm"] != "nginx" {
		t.Fatalf("SIGKILL 解析错误: %v", exits[1])
	}
}

// TestCheckDecision 校验能力决策：BTF 缺失不阻断（退出路径降级）。
func TestCheckDecision(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-o1")

	noBTF := features.Report{Checks: []features.Check{
		{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: features.CheckTracepoint, OK: true, Detail: "ok"},
		{Name: features.CheckRingbuf, OK: true, Detail: "ok"},
		{Name: features.CheckBTF, OK: false, Detail: "vmlinux BTF missing"},
	}}
	if d := p.Check(noBTF); !d.Enabled {
		t.Fatalf("BTF 缺失不应阻断 OOM 探针（退出路径降级）：%+v", d)
	}

	noRB := features.Report{Checks: []features.Check{
		{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: features.CheckTracepoint, OK: true, Detail: "ok"},
		{Name: features.CheckRingbuf, OK: false, Detail: "kernel < 5.8"},
	}}
	if d := p.Check(noRB); d.Enabled || !strings.Contains(d.Reason, "map_ringbuf") {
		t.Fatalf("无 ringbuf 应禁用：%+v", d)
	}
}

// TestEnrichCacheBounds 校验缓存有界与 TTL 语义。
func TestEnrichCacheBounds(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-o1")
	// 非 Linux / 无 /proc 的环境下 readProcIdentity 返回空 → Found=false。
	if got := p.enrich(999999); got != nil {
		t.Fatalf("无 /proc 平台应返回 nil，got %+v", got)
	}
	for i := uint32(0); i < enrichCacheMax+16; i++ {
		p.enrich(i)
	}
	p.enrichMu.Lock()
	n := len(p.enrichCache)
	p.enrichMu.Unlock()
	if n > enrichCacheMax {
		t.Fatalf("缓存应被限制在 %d 内，got %d", enrichCacheMax, n)
	}
}

// ---- #61 容器富化（fixture enricher） ----

// fixtureEnricher 是容器富化假件：只解析显式登记的 pid。
type fixtureEnricher map[uint32]map[string]any

func (f fixtureEnricher) Labels(pid uint32) map[string]any { return f[pid] }

// oomContainerFixture 返回 pid 4242 的容器标签（与 internal/cri 同键名）。
func oomContainerFixture() fixtureEnricher {
	return fixtureEnricher{4242: {
		"container_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"namespace":    "prod",
		"pod_name":     "web-7f9d",
		"pod_uid":      "11111111-2222-3333-4444-555555555555",
	}}
}

// TestHandleEventContainerLabels memory.oom 事件与 proc.exit 记录都按
// victim pid 落容器标签；富化器缺席 / 未解析则整体缺席。
func TestHandleEventContainerLabels(t *testing.T) {
	const keys = "container_id/namespace/pod_name/pod_uid"

	// 1) 可解析 → 事件与记录都带容器标签。
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-o1")
	p.SetContainerEnricher(oomContainerFixture())
	p.handleEvent(encodeEvent(t, ProbeEvent{Type: 1, Pid: 4242, TrigPid: 404, TrigComm: "alloc", CgroupID: 7}))
	p.handleEvent(encodeEvent(t, ProbeEvent{Type: 2, Pid: 4242, Tgid: 4240, ExitCode: 9, Signal: 9, Abnormal: 1, Comm: "nginx"}))

	if len(fe.events) != 1 {
		t.Fatalf("应发射 1 条 memory.oom: %d", len(fe.events))
	}
	labels := fe.events[0]["labels"].(map[string]any)
	for _, k := range []string{"container_id", "namespace", "pod_name", "pod_uid"} {
		if _, ok := labels[k]; !ok {
			t.Fatalf("memory.oom 缺少容器键 %s（%s）: %v", k, keys, labels)
		}
	}
	var exit map[string]any
	for _, r := range fe.records {
		if r["record"] == "proc.exit" {
			exit = r
		}
	}
	if exit == nil {
		t.Fatal("应有 proc.exit 记录")
	}
	if exit["container_id"] == nil || exit["namespace"] != "prod" {
		t.Fatalf("proc.exit 缺少容器标签: %v", exit)
	}

	// 2) 富化器缺席 → 事件照常产出，容器键整体缺席（不崩、不猜）。
	fe2 := &fakeEmitter{}
	p2 := New(fe2, 15*time.Second, "agent-o1")
	p2.handleEvent(encodeEvent(t, ProbeEvent{Type: 1, Pid: 4242, TrigPid: 404}))
	if len(fe2.events) != 1 {
		t.Fatalf("富化器缺席时事件应照常产出: %d", len(fe2.events))
	}
	l2 := fe2.events[0]["labels"].(map[string]any)
	if _, ok := l2["container_id"]; ok {
		t.Fatalf("富化器缺席不得出现容器键: %v", l2)
	}
	if l2["pid"] != uint32(4242) {
		t.Fatalf("pid 与富化无关，应保留: %v", l2)
	}

	// 3) 宿主 pid（未解析）→ 同样不合入。
	fe3 := &fakeEmitter{}
	p3 := New(fe3, 15*time.Second, "agent-o1")
	p3.SetContainerEnricher(oomContainerFixture())
	p3.handleEvent(encodeEvent(t, ProbeEvent{Type: 1, Pid: 7}))
	l3 := fe3.events[0]["labels"].(map[string]any)
	if _, ok := l3["container_id"]; ok {
		t.Fatalf("未解析不得合入容器标签: %v", l3)
	}
}
