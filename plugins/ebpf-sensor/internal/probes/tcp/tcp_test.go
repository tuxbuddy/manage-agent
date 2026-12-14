package tcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/histolog"
)

// fakeEmitter 捕获探针发射的全部记录。
type fakeEmitter struct {
	events       []map[string]any
	artifactRows []artifactRow
	records      []map[string]any
}

type artifactRow struct {
	kind        string
	value       float64
	labels      map[string]any
	artifact    map[string]any
	artifactRef string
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
	ev, err := bpfevent.NewEventNow(kind, value, opts)
	if err != nil {
		return err
	}
	ref := opts.ArtifactRef
	if ref == "" {
		ref = "auto"
	}
	f.events = append(f.events, ev)
	f.artifactRows = append(f.artifactRows, artifactRow{
		kind: kind, value: value, labels: opts.Labels, artifact: artifact, artifactRef: ref,
	})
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

// TestAggregateCounters 校验每 CPU 计数器聚合。
func TestAggregateCounters(t *testing.T) {
	got := aggregateCounters([]tcpTcpCounters{
		{Retrans: 3, ResetsSent: 1, ResetsRecv: 2, ResetTupleFull: 1,
			ConnectOk: 5, ConnectTimeout: 2, ConnectFail: 1, ConnectNoStart: 1,
			RttSamples: 7, ConnectSamples: 4},
		{Retrans: 4, ResetsSent: 0, ResetsRecv: 1, ResetTupleFull: 0,
			ConnectOk: 6, ConnectTimeout: 1, ConnectFail: 2, ConnectNoStart: 0,
			RttSamples: 8, ConnectSamples: 5},
	})
	if got.Retrans != 7 || got.ResetsSent != 1 || got.ResetsRecv != 3 ||
		got.ResetTupleFull != 1 || got.ConnectOk != 11 || got.ConnectTimeout != 3 ||
		got.ConnectFail != 3 || got.ConnectNoStart != 1 || got.RttSamples != 15 ||
		got.ConnectSamples != 9 {
		t.Fatalf("计数器聚合错误: %+v", got)
	}
}

// TestFormatDestAddr 校验前缀键展示（v4 /24 点分、v6 /48 冒分组）。
func TestFormatDestAddr(t *testing.T) {
	// 203.0.113.0/24：BE 值比特形态 0xCB007100。
	k := destKey{Family: 2, Addr: [4]uint32{0xCB007100 & 0xFFFFFF00}}
	if got := formatDestAddr(k); got != "203.0.113.0/24" {
		t.Fatalf("v4 前缀展示错误: %q", got)
	}
	// 2001:db8::/48。
	v6 := destKey{Family: 10, Addr: [4]uint32{0x20010db8, 0, 0, 0}}
	if got := formatDestAddr(v6); got != "2001:0db8:0000:0000:0000:0000:0000:0000" {
		t.Fatalf("v6 前缀展示错误: %q", got)
	}
	if got := formatDestKey(v6); !strings.HasPrefix(got, "inet6 2001:0db8") {
		t.Fatalf("formatDestKey 错误: %q", got)
	}
}

// TestFormatTuple 校验 RST 五元组展示。
func TestFormatTuple(t *testing.T) {
	k := resetKey{Dir: 1, Family: 2, Sport: 8080, Dport: 443,
		Saddr: [4]uint32{0x01020304}, Daddr: [4]uint32{0xCB007100}}
	got := formatTuple(k)
	want := "recv inet 1.2.3.4:8080 > 203.0.113.0:443"
	if got != want {
		t.Fatalf("formatTuple = %q, want %q", got, want)
	}
}

// TestEmitWindowContract 校验 net.tcp_retrans 事件与产物满足契约。
func TestEmitWindowContract(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-t1")

	end := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	connect := make([]uint64, histolog.MaxSlots)
	connect[8] = 5 // 建连 (128µs, 256µs]
	rtt := make([]uint64, histolog.MaxSlots)
	rtt[6] = 10 // rtt (32µs, 64µs]
	st := windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		Counters: tcpTcpCounters{
			Retrans: 7, ResetsSent: 1, ResetsRecv: 2,
			ConnectOk: 5, ConnectTimeout: 1,
			RttSamples: 10, ConnectSamples: 5,
		},
		ConnectSlots: connect,
		RttSlots:     rtt,
		Dests: []destCount{
			{Key: destKey{Family: 2, Addr: [4]uint32{0xCB007100}}, Count: 5},
			{Key: destKey{Family: 2, Addr: [4]uint32{0xCB007200}}, Count: 2},
		},
		Resets: []resetTuple{
			{Key: resetKey{Dir: 1, Family: 2, Sport: 8080, Dport: 443, Saddr: [4]uint32{1}, Daddr: [4]uint32{2}}},
		},
	}
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}

	// 事件行：value=窗口重传次数（count 单位），labels 齐备。
	if len(fe.events) != 1 || len(fe.artifactRows) != 1 {
		t.Fatalf("应各发射 1 条事件与 1 条产物，got %d/%d", len(fe.events), len(fe.artifactRows))
	}
	ev := fe.events[0]
	if err := bpfevent.ValidateEventMap(ev); err != nil {
		t.Fatalf("事件未通过契约校验: %v", err)
	}
	if ev["kind"] != "net.tcp_retrans" || ev["unit"] != "count" {
		t.Fatalf("kind/unit 错误: %v/%v", ev["kind"], ev["unit"])
	}
	if v, ok := ev["value"].(float64); !ok || v != 7 {
		t.Fatalf("value 应为 7，got %v", ev["value"])
	}
	row := fe.artifactRows[0]
	for _, k := range []string{"quality", "agent_id", "window_s", "resets_sent",
		"resets_received", "connect_ok", "connect_timeout", "rtt_samples", "dest_prefixes"} {
		if _, ok := row.labels[k]; !ok {
			t.Fatalf("labels 缺少 %s: %v", k, row.labels)
		}
	}
	if row.labels["quality"] != features.QualityValid {
		t.Fatalf("quality 应为 valid")
	}

	// 产物行：建连/RTT 直方图与 Top/RST 快照。
	art := row.artifact
	for _, k := range []string{"connect_hist", "rtt_hist", "dest_top", "resets"} {
		if _, ok := art[k]; !ok {
			t.Fatalf("产物缺少 %s: %v", k, art)
		}
	}
	ch, ok := art["connect_hist"].(map[string]any)
	if !ok {
		t.Fatalf("connect_hist 应为直方图对象: %v", art["connect_hist"])
	}
	chb, err := json.Marshal(ch)
	if err != nil {
		t.Fatal(err)
	}
	if err := bpfevent.ValidateHistogram(chb); err != nil {
		t.Fatalf("建连直方图未通过契约校验: %v", err)
	}
	sum, err := bpfevent.HistogramSummaryOf(mustHist(chb))
	if err != nil {
		t.Fatal(err)
	}
	if sum.TotalCount != 5 || sum.P99 != 256 {
		t.Fatalf("建连直方图摘要错误: %+v", sum)
	}
	if got := art["dest_top"].([]map[string]any); len(got) != 2 || got[0]["count"] != uint64(5) {
		t.Fatalf("dest_top 错误: %v", art["dest_top"])
	}
}

// TestEmitWindowZero 校验零重传窗口仍发事件（value=0）。
func TestEmitWindowZero(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-t1")
	end := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	st := windowStats{
		WindowStart:  end.Add(-15 * time.Second),
		WindowEnd:    end,
		ConnectSlots: make([]uint64, histolog.MaxSlots),
		RttSlots:     make([]uint64, histolog.MaxSlots),
	}
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	if len(fe.events) != 1 {
		t.Fatalf("零重传窗口也应发事件（value=0）")
	}
	if v, _ := fe.events[0]["value"].(float64); v != 0 {
		t.Fatalf("value 应为 0，got %v", fe.events[0]["value"])
	}
	if m, ok := fe.artifactRows[0].artifact["connect_hist"].(map[string]any); ok && len(m) != 0 {
		t.Fatalf("空直方图应为空对象")
	}
}

// TestCheckDecision 校验能力决策（需要 BTF）。
func TestCheckDecision(t *testing.T) {
	p := &Probe{em: &fakeEmitter{}}
	bad := features.Report{Checks: []features.Check{
		{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: features.CheckTracepoint, OK: true, Detail: "ok"},
		{Name: features.CheckBTF, OK: false, Detail: "vmlinux BTF missing"},
	}}
	if d := p.Check(bad); d.Enabled || !strings.Contains(d.Reason, "btf") {
		t.Fatalf("缺 BTF 应禁用：%+v", d)
	}
	good := features.Report{Checks: []features.Check{
		{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: features.CheckTracepoint, OK: true, Detail: "ok"},
		{Name: features.CheckBTF, OK: true, Detail: "ok"},
	}}
	if d := p.Check(good); !d.Enabled {
		t.Fatalf("能力齐备应启用：%+v", d)
	}
}

// mustHist 以 json.Number 形态解析直方图（契约校验器要求）。
func mustHist(raw []byte) map[string]any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		panic(err)
	}
	return v.(map[string]any)
}

// ---- #61 容器富化（fixture enricher） ----

// fixtureEnricher 是容器富化假件：只解析显式登记的 pid。
type fixtureEnricher map[uint32]map[string]any

func (f fixtureEnricher) Labels(pid uint32) map[string]any { return f[pid] }

// tcpContainerFixture 返回 pid 4242 的容器标签（与 internal/cri 同键名）。
func tcpContainerFixture() fixtureEnricher {
	return fixtureEnricher{4242: {
		"container_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"namespace":    "prod",
		"pod_name":     "web-7f9d",
		"pod_uid":      "11111111-2222-3333-4444-555555555555",
	}}
}

// retransWindow 构造带可归属重传 Top 的窗口快照。
func retransWindow() windowStats {
	end := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	return windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		Counters:    tcpTcpCounters{Retrans: 9},
		ConnectSlots: make([]uint64, histolog.MaxSlots),
		RttSlots:     make([]uint64, histolog.MaxSlots),
		RetransTop: []tgidCount{
			{Tgid: 4242, Count: 6},
			{Tgid: 7, Count: 3},
		},
		RetransAttributed:   9,
		RetransUnattributed: 0,
	}
}

// TestEmitWindowRetransTopLabels net.tcp_retrans 事件带可归属重传 Top-1 的
// pid 与容器标签，artifact 的 retrans_top 逐条也带。
func TestEmitWindowRetransTopLabels(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-t1")
	p.SetContainerEnricher(tcpContainerFixture())

	if err := p.emitWindow(retransWindow()); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	if len(fe.events) != 1 || len(fe.artifactRows) != 1 {
		t.Fatalf("应各发射 1 条事件与产物: %d/%d", len(fe.events), len(fe.artifactRows))
	}
	ev := fe.events[0]
	if err := bpfevent.ValidateEventMap(ev); err != nil {
		t.Fatalf("带容器标签的事件未过契约校验: %v", err)
	}
	row := fe.artifactRows[0]
	if row.labels["top_pid"] != uint32(4242) || row.labels["top_retrans"] != uint64(6) {
		t.Fatalf("Top 维度错误: %v", row.labels)
	}
	if row.labels["retrans_attributed"] != uint64(9) {
		t.Fatalf("retrans_attributed = %v", row.labels["retrans_attributed"])
	}
	for _, k := range []string{"container_id", "namespace", "pod_name", "pod_uid"} {
		if _, ok := row.labels[k]; !ok {
			t.Fatalf("net.tcp_retrans 缺少容器键 %s: %v", k, row.labels)
		}
	}
	top, ok := row.artifact["retrans_top"].([]map[string]any)
	if !ok || len(top) != 2 {
		t.Fatalf("retrans_top 形态错误: %v", row.artifact["retrans_top"])
	}
	if top[0]["tgid"] != uint32(4242) || top[0]["container_id"] == nil {
		t.Fatalf("retrans_top[0] 应带 pid 与容器标签: %v", top[0])
	}
	// 未归属的 pid（7 不在 fixture）→ 条目仍在，但不合入容器键。
	if _, ok := top[1]["container_id"]; ok {
		t.Fatalf("未解析条目不得合入容器标签: %v", top[1])
	}
}

// TestEmitWindowRetransTopNoEnricher 富化器缺席：top_pid 维度仍在，
// 容器键整体缺席，事件照常产出。
func TestEmitWindowRetransTopNoEnricher(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-t1")

	st := retransWindow()
	st.RetransUnattributed = 4 // 部分重传无归属（被动 accept 连接）→ 如实计数
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("富化器缺席时事件应照常产出: %v", err)
	}
	row := fe.artifactRows[0]
	if row.labels["top_pid"] != uint32(4242) {
		t.Fatalf("top_pid 与富化无关，应保留: %v", row.labels)
	}
	if row.labels["retrans_unattributed"] != uint64(4) {
		t.Fatalf("未归属计数应透传: %v", row.labels)
	}
	if _, ok := row.labels["container_id"]; ok {
		t.Fatalf("富化器缺席不得出现容器键: %v", row.labels)
	}
}
