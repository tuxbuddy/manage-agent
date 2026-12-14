package reclaim

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/histolog"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/ksym"
)

// fakeEmitter 捕获探针发射的全部记录（纯内存，无内核依赖），并让全部
// 契约事件走共享校验器——事件形态必须与 golden-vector 一致才算通过。
type fakeEmitter struct {
	events     []map[string]any
	histograms []histRow
	artifacts  []artifactRow
	records    []map[string]any
}

type histRow struct {
	kind     string
	histJSON []byte
	labels   map[string]any
}

type artifactRow struct {
	kind      string
	value     float64
	labels    map[string]any
	artifact  map[string]any
	artifacts []map[string]any // 多条记录时累积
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
	f.histograms = append(f.histograms, histRow{kind: kind, histJSON: histogramJSON, labels: opts.Labels})
	return nil
}

func (f *fakeEmitter) EmitEventArtifactBatch(kind string, value float64, opts bpfevent.EventOptions, artifactName string, artifact map[string]any) error {
	// 事件侧必须通过共享校验器（kind/unit/labels 契约）。
	ev, err := bpfevent.NewEventNow(kind, value, opts)
	if err != nil {
		return err
	}
	f.events = append(f.events, ev)
	row := artifactRow{kind: kind, value: value, labels: opts.Labels, artifact: artifact}
	row.artifact["record"] = artifactName
	f.artifacts = append(f.artifacts, row)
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

// ---- 内核版本解析 ----

func TestParseKernelVersion(t *testing.T) {
	cases := []struct {
		release   string
		maj, min  int
		ok        bool
	}{
		{"5.15.0-91-generic", 5, 15, true},
		{"6.1.5", 6, 1, true},
		{"4.19.90", 4, 19, true},
		{"6.12.1-tux", 6, 12, true},
		{"", 0, 0, false},
		{"weird", 0, 0, false},
		{"x.y.z", 0, 0, false},
	}
	for _, c := range cases {
		maj, min, ok := parseKernelVersion(c.release)
		if maj != c.maj || min != c.min || ok != c.ok {
			t.Errorf("parseKernelVersion(%q) = (%d,%d,%v), want (%d,%d,%v)",
				c.release, maj, min, ok, c.maj, c.min, c.ok)
		}
	}
}

// ---- drop reason 名称表（内核自述，零伪造） ----

// format57 模拟 5.17–6.0 era 的 kfree_skb format 文本（含 SKB_NOT_DROPPED_YET）。
const format57 = `name: kfree_skb
ID: 1337
format:
	field:unsigned short common_type;	offset:0;	size:2;
	field:unsigned char common_flags;	offset:2;	size:1;

	field:void * skbaddr;	offset:8;	size:8;
	field:void * location;	offset:16;	size:8;
	field:unsigned short protocol;	offset:24;	size:2;
	field:int reason;	offset:28;	size:4;

print fmt: "%p: dropped by %ps reason=%s", __entry->skbaddr, __entry->location,
	   __print_symbolic(__entry->reason,
			    { SKB_NOT_DROPPED_YET, "NOT_DROPPED_YET" },
			    { SKB_DROP_REASON_NOT_SPECIFIED, "NOT_SPECIFIED" },
			    { SKB_DROP_REASON_NO_SPACE, "NO_SPACE" },
			    { SKB_DROP_REASON_NO_SOCKET, "NO_SOCKET" },
			    { SKB_DROP_REASON_BPF_CGROUP, "BPF_CGROUP" })
`

// format61 模拟 6.1+ era：枚举去掉 SKB_NOT_DROPPED_YET，NOT_SPECIFIED 为 0。
const format61 = `name: kfree_skb
format:
	field:int reason;	offset:28;	size:4;

print fmt: "reason=%s",
	   __print_symbolic(__entry->reason,
			    { SKB_DROP_REASON_NOT_SPECIFIED, "NOT_SPECIFIED" },
			    { SKB_DROP_REASON_NO_SOCKET, "NO_SOCKET" },
			    { SKB_DROP_REASON_BPF_CGROUP, "BPF_CGROUP" })
`

func TestParseDropReasonFormat(t *testing.T) {
	names := parseDropReasonFormat(format57)
	if len(names) != 5 {
		t.Fatalf("5.17 era 应解析出 5 个名称，实际 %d: %v", len(names), names)
	}
	if names[0] != "NOT_DROPPED_YET" || names[3] != "NO_SOCKET" || names[4] != "BPF_CGROUP" {
		t.Fatalf("名称/顺序错误: %v", names)
	}
	if got := parseDropReasonFormat(""); got != nil {
		t.Fatalf("空文本应返回 nil，got %v", got)
	}
	if got := parseDropReasonFormat("name: kfree_skb\nformat:\n\tfield:int x;\n"); got != nil {
		t.Fatalf("无 print fmt 应返回 nil，got %v", got)
	}
}

func TestBuildReasonTableAnchors(t *testing.T) {
	// 5.17 era：表首 NOT_DROPPED_YET → base 0，NOT_SPECIFIED=1，NO_SOCKET=3。
	tbl := buildReasonTable(parseDropReasonFormat(format57), 5, 17)
	if tbl == nil {
		t.Fatal("5.17 era 表不应为 nil")
	}
	if tbl[1] != "NOT_SPECIFIED" || tbl[3] != "NO_SOCKET" || tbl[0] != "NOT_DROPPED_YET" || tbl[4] != "BPF_CGROUP" {
		t.Fatalf("5.17 锚定错误: %v", tbl)
	}
	// 6.1 era：NOT_SPECIFIED=0，NO_SOCKET=1。
	tbl61 := buildReasonTable(parseDropReasonFormat(format61), 6, 1)
	if tbl61 == nil {
		t.Fatal("6.1 era 表不应为 nil")
	}
	if tbl61[0] != "NOT_SPECIFIED" || tbl61[1] != "NO_SOCKET" {
		t.Fatalf("6.1 锚定错误: %v", tbl61)
	}
	// 未知锚名 → nil（调用方回退十进制码）。
	if got := buildReasonTable([]string{"SOMETHING_ELSE"}, 6, 1); got != nil {
		t.Fatalf("未知锚名应返回 nil，got %v", got)
	}
	if got := buildReasonTable(nil, 6, 1); got != nil {
		t.Fatalf("空表应返回 nil，got %v", got)
	}
}

func TestReasonLabel(t *testing.T) {
	tbl := buildReasonTable(parseDropReasonFormat(format57), 5, 17)
	if got := reasonLabel(3, tbl); got != "NO_SOCKET" {
		t.Fatalf("reasonLabel(3) = %q, want NO_SOCKET", got)
	}
	// 表外编码如实输出十进制，绝不造名。
	if got := reasonLabel(99, tbl); got != "99" {
		t.Fatalf("reasonLabel(99) = %q, want \"99\"", got)
	}
	if got := reasonLabel(3, nil); got != "3" {
		t.Fatalf("无表时应输出十进制码，got %q", got)
	}
}

// ---- Top-K 选择 ----

func TestTopReclaim(t *testing.T) {
	procs := map[uint32]procReclaim{
		1: {Comm: "a", TotalUS: 100, Count: 5},
		2: {Comm: "b", TotalUS: 900, Count: 9},
		3: {Comm: "c", TotalUS: 900, Count: 4},
	}
	top := topReclaim(procs, 2)
	if len(top) != 2 || top[0].PID != 2 || top[1].PID != 3 {
		t.Fatalf("topReclaim 排序错误: %+v", top)
	}
	if topReclaim(procs, 0) != nil {
		t.Fatal("k<=0 应返回 nil")
	}
}

func TestTopReasonsAndSites(t *testing.T) {
	counts := map[uint32]uint64{7: 1, 3: 5, 9: 5}
	got := topReasons([]uint32{7, 3, 9}, counts, 2)
	if len(got) != 2 || got[0] != 3 || got[1] != 9 {
		t.Fatalf("topReasons = %v，want [3 9]（同计数按编码升序）", got)
	}
	siteCounts := map[uint64]uint64{0xff00: 2, 0xff10: 8}
	sites := topSites([]uint64{0xff00, 0xff10}, siteCounts, 5)
	if len(sites) != 2 || sites[0] != 0xff10 {
		t.Fatalf("topSites = %v", sites)
	}
}

// ---- 设备名解析 ----

func TestIfindexResolver(t *testing.T) {
	dir := t.TempDir()
	write := func(name, idx string) {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "ifindex"), []byte(idx+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("eth0", "2")
	write("eth1", "3")

	r := newIfindexResolver(dir)
	if got, _ := r.resolve(2); got != "eth0" {
		t.Fatalf("resolve(2) = %q, want eth0", got)
	}
	if got, _ := r.resolve(3); got != "eth1" {
		t.Fatalf("resolve(3) = %q, want eth1", got)
	}
	// 未知 ifindex：保留编号事实，不编造设备名。
	if got, _ := r.resolve(42); got != "if42" {
		t.Fatalf("resolve(42) = %q, want if42", got)
	}
	// 目录不可读：同样回退编号。
	r2 := newIfindexResolver(filepath.Join(dir, "missing"))
	if got, _ := r2.resolve(7); got != "if7" {
		t.Fatalf("resolve(7) = %q, want if7", got)
	}
}

// ---- 事件发射形态（对齐 golden-vector 形状） ----

func newTestProbe(em *fakeEmitter, reasons map[uint32]string, kernelReason bool) *Probe {
	p := &Probe{
		em:               em,
		interval:         defaultInterval,
		agentID:          "node-1",
		kernelDropReason: kernelReason,
		reasons:          reasons,
		ksyms:            ksym.NewSource(fakeSource{text: kallsymsFixture}),
		ifnames:          newIfindexResolver(""),
	}
	p.ifnames.byIndex = map[uint32]string{2: "eth0"}
	p.ifnames.scanned = true
	p.degraded = nil
	return p
}

type fakeSource struct{ text string }

func (s fakeSource) ReadAll() ([]byte, error) { return []byte(s.text), nil }

// kallsymsFixture 模拟 /proc/kallsyms 文本（地址升序）。
const kallsymsFixture = `
ffff000000000000 T _text
ffff000001234000 T ip_rcv
ffff000004560000 T tcp_v4_rcv
`

func TestEmitReclaimHistogramGoldenShape(t *testing.T) {
	em := &fakeEmitter{}
	p := newTestProbe(em, map[uint32]string{}, false)

	w := newWindow()
	w.WindowStart = mustTime(t, "2026-12-12T00:00:00Z")
	w.WindowEnd = mustTime(t, "2026-12-12T00:00:15Z")
	w.ReclaimHist = make([]uint64, histolog.MaxSlots)
	w.ReclaimHist[histolog.Log2Slot(24500)] = 3 // 与 golden 向量 memory_direct_reclaim_ok 的量级对齐
	w.Begins, w.Ends = 3, 3
	w.ReclaimProcs[612] = procReclaim{Comm: "clickhouse", TotalUS: 24500 * 3, Count: 3}
	w.ReclaimProcKeys = []uint32{612}
	w.ReclaimTop = topReclaim(w.ReclaimProcs, topK)

	if err := p.emit(&w); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if len(em.histograms) != 1 {
		t.Fatalf("应发射 1 条直方图批次，实际 %d", len(em.histograms))
	}
	h := em.histograms[0]
	if h.kind != "memory.direct_reclaim" {
		t.Fatalf("kind = %q", h.kind)
	}
	// 与共享契约校验器核对分位（value 形态与 golden 向量 value=24500 同源）。
	sum, err := histSummaryFromJSON(h.histJSON)
	if err != nil {
		t.Fatalf("直方图契约校验: %v", err)
	}
	if sum.TotalCount != 3 {
		t.Fatalf("总样本应为 3，实际 %d", sum.TotalCount)
	}
	if h.labels["top_comm"] != "clickhouse" || h.labels["agent_id"] != "node-1" {
		t.Fatalf("标签缺失: %v", h.labels)
	}

	// 空窗口：不发契约事件。
	em2 := &fakeEmitter{}
	p2 := newTestProbe(em2, nil, false)
	w2 := newWindow()
	w2.WindowStart = w.WindowStart
	w2.WindowEnd = w.WindowEnd
	if err := p2.emit(&w2); err != nil {
		t.Fatalf("emit empty: %v", err)
	}
	if len(em2.histograms) != 0 || len(em2.events) != 0 {
		t.Fatalf("空窗口不应发契约事件")
	}
}

func TestEmitSkbDropReasonMode(t *testing.T) {
	em := &fakeEmitter{}
	tbl := buildReasonTable(parseDropReasonFormat(format57), 5, 17)
	p := newTestProbe(em, tbl, true)

	w := newWindow()
	w.WindowStart = mustTime(t, "2026-12-12T00:00:15Z")
	w.WindowEnd = mustTime(t, "2026-12-12T00:00:30Z")
	w.Drops = 7
	w.ReasonCounts = map[uint32]uint64{3: 4, 14: 3} // NO_SOCKET / BPF_CGROUP（5.17 编号）
	w.ReasonKeys = []uint32{3, 14}
	w.DevCounts = map[reasonDev]uint64{{reason: 3, ifindex: 2}: 4}
	w.DevKeys = []reasonDev{{reason: 3, ifindex: 2}}
	w.SiteCounts = map[uint64]uint64{0xffff000001234030: 4}
	w.SiteKeys = []uint64{0xffff000001234030}
	for addr := range w.SiteCounts {
		text, unresolved := p.ksyms.ResolveOrHex(addr)
		w.SiteSyms[addr] = siteSym{text: text, unresolved: unresolved}
	}

	if err := p.emit(&w); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if len(em.events) != 2 {
		t.Fatalf("应按 reason 发 2 条事件，实际 %d", len(em.events))
	}
	// 事件已过共享校验器（NewEventNow 校验 kind/unit/labels）。
	first := em.events[0]
	if first["kind"] != "net.skb_drop" {
		t.Fatalf("kind = %v", first["kind"])
	}
	labels := em.artifacts[0].labels
	if labels["reason"] != "NO_SOCKET" {
		t.Fatalf("reason 标签 = %v", labels["reason"])
	}
	if labels["device"] != "eth0" {
		t.Fatalf("device 标签 = %v", labels["device"])
	}
	if em.artifacts[0].artifact["legacy_mode"] != false {
		t.Fatalf("legacy_mode 应为 false")
	}
	// 产物里的调用点应被 kallsyms 符号化（fixture: ip_rcv + 0x30）。
	sites := em.artifacts[0].artifact["sites"].([]map[string]any)
	if len(sites) != 1 || sites[0]["call_site"] != "ip_rcv+0x30" || sites[0]["unresolved"] != false {
		t.Fatalf("调用点符号化错误: %+v", sites)
	}
}

func TestEmitSkbDropLegacyMode(t *testing.T) {
	em := &fakeEmitter{}
	p := newTestProbe(em, nil, false)

	w := newWindow()
	w.WindowStart = mustTime(t, "2026-12-12T00:00:15Z")
	w.WindowEnd = mustTime(t, "2026-12-12T00:00:30Z")
	w.Drops = 5
	// legacy 模式下 reason 字段是 padding 噪声，即使有计数也必须忽略。
	w.ReasonCounts = map[uint32]uint64{291: 5}
	w.ReasonKeys = []uint32{291}
	w.SiteCounts = map[uint64]uint64{
		0xffff000001234030: 4, // ip_rcv+0x30（可符号化）
		0xdeadbeef00000000: 1, // 低于最低符号 → 原始地址 + unresolved
	}
	w.SiteKeys = []uint64{0xffff000001234030, 0xdeadbeef00000000}
	// 与 collectSkb 相同的符号解析步骤。
	for addr := range w.SiteCounts {
		text, unresolved := p.ksyms.ResolveOrHex(addr)
		w.SiteSyms[addr] = siteSym{text: text, unresolved: unresolved}
	}

	if err := p.emit(&w); err != nil {
		t.Fatalf("emit: %v", err)
	}
	if len(em.events) != 2 {
		t.Fatalf("应按调用点发 2 条事件，实际 %d", len(em.events))
	}
	for i, ev := range em.events {
		if ev["kind"] != "net.skb_drop" {
			t.Fatalf("kind = %v", ev["kind"])
		}
		labels := em.artifacts[i].labels
		if labels["reason"] != LegacyReasonLabel {
			t.Fatalf("legacy reason 标签必须为 %q，got %v", LegacyReasonLabel, labels["reason"])
		}
		if _, ok := labels["call_site"]; !ok {
			t.Fatalf("legacy 事件必须带 call_site 标签: %v", labels)
		}
	}
	if em.artifacts[0].labels["call_site"] != "ip_rcv+0x30" || em.artifacts[0].labels["unresolved"] != false {
		t.Fatalf("可符号化调用点标注错误: %v", em.artifacts[0].labels)
	}
	if em.artifacts[1].labels["call_site"] != "0xdeadbeef00000000" || em.artifacts[1].labels["unresolved"] != true {
		t.Fatalf("不可符号化调用点必须为原始地址且 unresolved=true: %v", em.artifacts[1].labels)
	}
	if em.artifacts[0].artifact["legacy_mode"] != true {
		t.Fatalf("legacy_mode 应为 true")
	}
}

// ---- 降级决策 ----

func reportWith(checks ...features.Check) features.Report {
	return features.Report{KernelRelease: "6.1.5", Checks: checks}
}

func bpfOKReport() features.Report {
	return reportWith(
		features.Check{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		features.Check{Name: features.CheckTracepoint, OK: true, Detail: "ok"},
		features.Check{Name: features.CheckBTF, OK: true, Detail: "ok"},
	)
}

func TestCheckDecisions(t *testing.T) {
	em := &fakeEmitter{}
	p := New(em, 0, "node-1")
	if p.Name() != Name {
		t.Fatalf("Name = %q", p.Name())
	}

	// 能力齐全 → 启用。
	if d := p.Check(bpfOKReport()); !d.Enabled {
		t.Fatalf("bpf+tracepoint 齐全应启用: %+v", d)
	}
	// 缺 bpf_syscall → unsupported 且结构化原因。
	rep := bpfOKReport()
	rep.Checks[0].OK = false
	rep.Checks[0].Detail = "seccomp denied"
	if d := p.Check(rep); d.Enabled || !strings.Contains(d.Reason, features.CheckBPFSyscall) {
		t.Fatalf("缺 bpf_syscall 应禁用且带原因: %+v", d)
	}
	// 缺 tracepoint → unsupported。
	rep2 := bpfOKReport()
	rep2.Checks[1].OK = false
	if d := p.Check(rep2); d.Enabled {
		t.Fatalf("缺 tracepoint 应禁用")
	}
}

func TestDropReasonModeDegrades(t *testing.T) {
	origRead := readTracefsFile
	defer func() { readTracefsFile = origRead }()

	// 5.15 内核：<5.17 → call-site 降级路径，reason 字段绝不当真。
	em := &fakeEmitter{}
	p := &Probe{em: em, interval: defaultInterval, agentID: "n",
		ksyms:   ksym.NewSource(fakeSource{text: kallsymsFixture}),
		ifnames: newIfindexResolver("")}
	readTracefsFile = func(rel string) string { return format57 }
	p.dropReasonMode(reportWithKernel("5.15.0-91-generic"))
	if p.kernelDropReason {
		t.Fatal("5.15 应走 call-site 降级路径")
	}
	if len(p.degraded) != 1 || !strings.Contains(p.degraded[0], "< 5.17") {
		t.Fatalf("应记录降级原因: %v", p.degraded)
	}

	// 6.1 内核 + 可锚定 format → reason 名称模式。
	p2 := &Probe{em: em, interval: defaultInterval, agentID: "n",
		ksyms:   ksym.NewSource(fakeSource{text: kallsymsFixture}),
		ifnames: newIfindexResolver("")}
	readTracefsFile = func(rel string) string { return format61 }
	p2.dropReasonMode(reportWithKernel("6.1.5"))
	if !p2.kernelDropReason || p2.reasons == nil || p2.reasons[1] != "NO_SOCKET" {
		t.Fatalf("6.1 + format 应为 reason 名称模式: %v", p2.reasons)
	}

	// 6.1 内核 + tracefs 不可读 → 数值 reason 模式（如实输出十进制码）。
	p3 := &Probe{em: em, interval: defaultInterval, agentID: "n",
		ksyms:   ksym.NewSource(fakeSource{text: kallsymsFixture}),
		ifnames: newIfindexResolver("")}
	readTracefsFile = func(rel string) string { return "" }
	p3.dropReasonMode(reportWithKernel("6.1.5"))
	if !p3.kernelDropReason || p3.reasons != nil {
		t.Fatalf("tracefs 不可读应为数值模式（kernelDropReason=true, reasons=nil）")
	}
	if len(p3.degraded) != 1 || !strings.Contains(p3.degraded[0], "numeric") {
		t.Fatalf("应记录数值模式降级原因: %v", p3.degraded)
	}
}

// reportWithKernel 构造带内核版本号的能力报告。
func reportWithKernel(release string) features.Report {
	return features.Report{KernelRelease: release}
}

// TestSkbAttachChain 锁定 kfree_skb 挂载链的形态选择（Debian 5.10 矩阵
// "setting perf event bpf program: permission denied" 回归）：
//   - 同一 tracepoint 只挂一个程序（挂两个会重复计数）；
//   - <5.17 必须走 legacy 形态（不读 ctx->reason——老内核 kfree_skb 事件
//     trace_event_get_offsets==26，读 reason 使 max_ctx_offset=32 被内核
//     以 EACCES 拒绝挂载）；
//   - dev 形态仅在有 BTF 时作首选，失败回退基础形态。
func TestSkbAttachChain(t *testing.T) {
	objs := &reclaimObjects{
		TpKfreeSkb:          new(ebpf.Program),
		TpKfreeSkbDev:       new(ebpf.Program),
		TpKfreeSkbLegacy:    new(ebpf.Program),
		TpKfreeSkbDevLegacy: new(ebpf.Program),
	}
	cases := []struct {
		kernelReason, devBTF bool
		wantForms            []string
		wantProgs            []*ebpf.Program
	}{
		{true, true,
			[]string{"tp_kfree_skb_dev", "tp_kfree_skb"},
			[]*ebpf.Program{objs.TpKfreeSkbDev, objs.TpKfreeSkb}},
		{true, false,
			[]string{"tp_kfree_skb"},
			[]*ebpf.Program{objs.TpKfreeSkb}},
		{false, true,
			[]string{"tp_kfree_skb_dev_legacy", "tp_kfree_skb_legacy"},
			[]*ebpf.Program{objs.TpKfreeSkbDevLegacy, objs.TpKfreeSkbLegacy}},
		{false, false,
			[]string{"tp_kfree_skb_legacy"},
			[]*ebpf.Program{objs.TpKfreeSkbLegacy}},
	}
	for _, tc := range cases {
		chain := skbAttachChain(objs, tc.kernelReason, tc.devBTF)
		if len(chain) != len(tc.wantForms) {
			t.Fatalf("kernelReason=%v devBTF=%v: chain len = %d, want %d (%+v)",
				tc.kernelReason, tc.devBTF, len(chain), len(tc.wantForms), chain)
		}
		for i, c := range chain {
			if c.form != tc.wantForms[i] || c.prog != tc.wantProgs[i] {
				t.Fatalf("kernelReason=%v devBTF=%v: chain[%d] = {%s %v}, want {%s %v}",
					tc.kernelReason, tc.devBTF, i, c.form, c.prog, tc.wantForms[i], tc.wantProgs[i])
			}
		}
	}
}

func TestDominantDeviceForReason(t *testing.T) {
	w := newWindow()
	w.DevCounts = map[reasonDev]uint64{
		{reason: 3, ifindex: 2}: 3,
		{reason: 3, ifindex: 5}: 9,
		{reason: 9, ifindex: 2}: 1,
	}
	w.DevKeys = []reasonDev{{reason: 3, ifindex: 2}, {reason: 3, ifindex: 5}, {reason: 9, ifindex: 2}}
	name := func(idx uint32) (string, bool) { return fmt.Sprintf("dev%d", idx), true }
	dev, idx, ok := dominantDeviceForReason(3, &w, name)
	if !ok || dev != "dev5" || idx != 5 {
		t.Fatalf("dominantDeviceForReason(3) = (%q,%d,%v)", dev, idx, ok)
	}
	if _, _, ok := dominantDeviceForReason(77, &w, name); ok {
		t.Fatal("无设备记录的 reason 应返回 ok=false")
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

// histSummaryFromJSON 经 json.Number 往返后在内存直方图对象上计算摘要
//（与发射路径 bpfevent 校验同源）。
func histSummaryFromJSON(raw []byte) (bpfevent.HistogramSummary, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return bpfevent.HistogramSummary{}, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return bpfevent.HistogramSummary{}, fmt.Errorf("直方图 JSON 不是对象")
	}
	return bpfevent.HistogramSummaryOf(obj)
}

// ---- #63 memcg 回收入口路径标注 ----

// TestReclaimScopeLabel 窗口级路径拆分：direct / memcg / mixed / none。
// 绝不把 memcg 路径冒充成 direct（6.8+ 实测 direct 对 pod 限额不发射）。
func TestReclaimScopeLabel(t *testing.T) {
	cases := []struct {
		begins, memcg uint64
		want          string
	}{
		{0, 0, "none"},
		{10, 0, "direct"},
		{0, 10, "memcg"},
		{7, 7, "memcg"},
		{10, 7, "mixed"},
	}
	for _, c := range cases {
		if got := reclaimScopeLabel(c.begins, c.memcg); got != c.want {
			t.Errorf("reclaimScopeLabel(%d, %d) = %q, want %q", c.begins, c.memcg, got, c.want)
		}
	}
}

// TestReclaimStatsCarryMemcgScope reclaim.stats 必须带 memcg_begins 与 scope，
// 否则「memcg 路径已接入」在输出上不可观测（等于没接）。
func TestReclaimStatsCarryMemcgScope(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "node-1")
	w := newWindow()
	w.Begins = 10
	w.MemcgBegins = 4
	if err := p.emit(&w); err != nil {
		t.Fatalf("emit: %v", err)
	}
	var stats map[string]any
	for _, r := range fe.records {
		if r["record"] == "reclaim.stats" {
			stats = r
		}
	}
	if stats == nil {
		t.Fatal("应发射 reclaim.stats")
	}
	if stats["memcg_begins"] != uint64(4) {
		t.Fatalf("memcg_begins = %v", stats["memcg_begins"])
	}
	if stats["scope"] != "mixed" {
		t.Fatalf("scope = %v, want mixed", stats["scope"])
	}
}
