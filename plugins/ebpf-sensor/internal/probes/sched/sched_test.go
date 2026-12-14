package sched

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/emit"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/histolog"
)

// fakeEmitter 捕获探针发射的全部记录（纯内存，无内核依赖）。
type fakeEmitter struct {
	events    []map[string]any
	histogram []histRow
	records   []map[string]any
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
	f.histogram = append(f.histogram, histRow{kind: kind, histJSON: histogramJSON, labels: opts.Labels, extra: extra})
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

func TestAggregateHist(t *testing.T) {
	perCPU := []schedCpuHist{
		{Slots: [32]uint64{1: 3, 4: 10}},
		{Slots: [32]uint64{4: 5, 31: 2}},
	}
	got := aggregateHist(perCPU)
	if got[1] != 3 || got[4] != 15 || got[31] != 2 {
		t.Fatalf("aggregateHist 聚合错误: %v", got)
	}
	if histolog.Total(got) != 20 {
		t.Fatalf("总样本数应为 20，实际 %d", histolog.Total(got))
	}
}

func TestAggregateCounters(t *testing.T) {
	perCPU := []schedCpuCounters{
		{Switches: 10, SwitchesVoluntary: 6, SwitchesPreempt: 4, Migrations: 1, StartDropped: 0, Wakeups: 9},
		{Switches: 5, SwitchesVoluntary: 2, SwitchesPreempt: 3, Migrations: 2, StartDropped: 1, Wakeups: 7},
	}
	c := aggregateCounters(perCPU)
	if c.Switches != 15 || c.SwitchesVoluntary != 8 || c.SwitchesPreempt != 7 ||
		c.Migrations != 3 || c.StartDropped != 1 || c.Wakeups != 16 {
		t.Fatalf("aggregateCounters 聚合错误: %+v", c)
	}
}

func TestTopProcs(t *testing.T) {
	procs := map[uint32]schedProcStat{
		1: {WaitNs: 100, WaitCount: 5, Comm: commOf("a")},
		2: {WaitNs: 900, WaitCount: 9, Comm: commOf("bb")},
		3: {WaitNs: 900, WaitCount: 4, Comm: commOf("cc")},
		4: {WaitNs: 10, WaitCount: 1, Comm: commOf("d")},
	}
	top := topProcs(procs, 2)
	if len(top) != 2 {
		t.Fatalf("应只取前 2 个，实际 %d", len(top))
	}
	if top[0].PID != 2 || top[1].PID != 3 {
		t.Fatalf("排序错误：want [2 3]，got [%d %d]", top[0].PID, top[1].PID)
	}
	if top[0].Comm != "bb" {
		t.Fatalf("comm 解析错误：%q", top[0].Comm)
	}
	if got := topProcs(procs, 0); got != nil {
		t.Fatalf("k<=0 应返回 nil，got %v", got)
	}
}

// commOf 构造内核 comm 的 int8 数组。
func commOf(s string) [16]int8 {
	var b [16]int8
	for i := 0; i < len(s) && i < 16; i++ {
		b[i] = int8(s[i])
	}
	return b
}

func TestCommString(t *testing.T) {
	if got := commString(commOf("ffmpeg")); got != "ffmpeg" {
		t.Fatalf("commString = %q", got)
	}
	var zero [16]int8
	if got := commString(zero); got != "" {
		t.Fatalf("空 comm 应为空串，got %q", got)
	}
}

// TestLog2SlotMirror 校验用户态 Log2Slot 与 C 侧 sensor_log2_slot 定义一致
// （slot i 覆盖 (2^(i-1), 2^i]，上界 le=2^i；溢出钳制进最后一桶）。
func TestLog2SlotMirror(t *testing.T) {
	cases := []struct {
		v    uint64
		want uint32
	}{
		{0, 0}, {1, 1}, {2, 2}, {3, 2}, {4, 3}, {8, 4},
		{1 << 20, 21},
		{1 << 31, 31}, // slot 32 钳制进最后一桶（SENSOR_MAX_SLOTS=32）
		{1 << 32, 31}, // 超出 u32 的先钳制到 0xFFFFFFFF，同样落在 slot 31
	}
	for _, c := range cases {
		if got := histolog.Log2Slot(c.v); got != c.want {
			t.Errorf("Log2Slot(%d)=%d, want %d", c.v, got, c.want)
		}
		if le := histolog.BucketLE(c.want); le != 1<<c.want {
			t.Errorf("BucketLE(%d)=%d", c.want, le)
		}
	}
}

// TestEmitWindowContract 校验窗口发射的契约事件与直方图产物完全满足
// bpf-event/v1（与 internal/bpfevent 的黄金向量同一套校验器）。
func TestEmitWindowContract(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-test-1")

	end := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	hist := make([]uint64, histolog.MaxSlots)
	hist[4] = 10 // 全部样本落在 (8ns, 16ns] → p99 桶上界 = 16ns
	st := windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		Hist:        hist,
		PerCPUHist:  [][]uint64{hist},
		Counters:    schedCpuCounters{Switches: 1500, SwitchesVoluntary: 900, SwitchesPreempt: 600, Migrations: 7, Wakeups: 120},
		Procs:       map[uint32]schedProcStat{},
		Top:         []procTop{{PID: 42, Comm: "ffmpeg", WaitNS: 160, WaitCount: 10}},
	}
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}

	// 1) 本地统计记录存在且包含切换速率。
	var stats map[string]any
	for _, r := range fe.records {
		if r["record"] == "sched.stats" {
			stats = r
			break
		}
	}
	if stats == nil {
		t.Fatalf("缺少 sched.stats 记录: %v", fe.records)
	}
	if v, ok := stats["switches_per_sec"].(float64); !ok || v != 100 {
		t.Fatalf("switches_per_sec 应为 100，got %v", stats["switches_per_sec"])
	}

	// 2) 直方图批次事件满足契约（value=p99 桶上界，unit 匹配 kind）。
	if len(fe.histogram) != 1 {
		t.Fatalf("应发射 1 条直方图批次，got %d", len(fe.histogram))
	}
	row := fe.histogram[0]
	if row.kind != "sched.runqlat" {
		t.Fatalf("kind = %s", row.kind)
	}
	dec := json.NewDecoder(bytes.NewReader(row.histJSON))
	dec.UseNumber()
	var histObj any
	if err := dec.Decode(&histObj); err != nil {
		t.Fatalf("直方图 JSON 非法: %v", err)
	}
	event, err := bpfevent.HistogramBatchEvent(row.histJSON, row.kind, "2026-12-13T08:00:00Z", "ref-1")
	if err != nil {
		t.Fatalf("构造批次事件失败: %v", err)
	}
	if v, ok := event["value"].(float64); !ok || v != 16 {
		t.Fatalf("p99 桶上界应为 16ns，got %v", event["value"])
	}
	if err := bpfevent.ValidateEventMap(event); err != nil {
		t.Fatalf("批次事件未通过契约校验: %v", err)
	}

	// 3) 产物直方图通过共享校验器（桶升序、累计计数）。
	if err := bpfevent.ValidateHistogram(row.histJSON); err != nil {
		t.Fatalf("直方图未通过契约校验: %v", err)
	}

	// 4) 标签包含窗口、质量标记与 Top 进程。
	for _, k := range []string{"quality", "agent_id", "window_start", "window_end", "switches_per_sec", "top_pid", "top_comm"} {
		if _, ok := row.labels[k]; !ok {
			t.Fatalf("labels 缺少 %s: %v", k, row.labels)
		}
	}
	if row.labels["quality"] != features.QualityValid {
		t.Fatalf("quality 应为 valid，got %v", row.labels["quality"])
	}
	if row.labels["top_comm"] != "ffmpeg" {
		t.Fatalf("top_comm 应为 ffmpeg，got %v", row.labels["top_comm"])
	}
}

// TestEmitWindowEmpty 覆盖空窗口：不发契约事件，但保留本地统计记录。
func TestEmitWindowEmpty(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-test-1")
	end := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	st := windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		Hist:        make([]uint64, histolog.MaxSlots),
		Procs:       map[uint32]schedProcStat{},
	}
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	if len(fe.histogram) != 0 {
		t.Fatalf("空窗口不应发射直方图批次，got %d", len(fe.histogram))
	}
	if len(fe.records) != 1 {
		t.Fatalf("空窗口仍应有 sched.stats 记录，got %d", len(fe.records))
	}
}

// TestCheckDecision 校验能力决策：缺 bpf(2) 或 tracepoint 时探针被跳过并说明原因。
func TestCheckDecision(t *testing.T) {
	p := &Probe{em: &fakeEmitter{}}
	empty := features.Report{Checks: []features.Check{
		{Name: features.CheckBPFSyscall, OK: false, Detail: "blocked"},
		{Name: features.CheckTracepoint, OK: false, Detail: "denied"},
	}}
	d := p.Check(empty)
	if d.Enabled {
		t.Fatal("能力不足时应禁用探针")
	}
	if !strings.Contains(d.Reason, "bpf_syscall") || !strings.Contains(d.Reason, "prog_tracepoint") {
		t.Fatalf("原因应包含缺失项：%q", d.Reason)
	}

	ok := features.Report{Checks: []features.Check{
		{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: features.CheckTracepoint, OK: true, Detail: "ok"},
	}}
	if d := p.Check(ok); !d.Enabled {
		t.Fatal("能力齐备时应启用探针")
	}
}

// TestEmitterGoldenVector 一致性：emit 包产出的 sched.runqlat 事件与共享黄金向量
// sched_runqlat_ok 走同一校验器，对同一份向量场景保持 valid。
func TestEmitterGoldenVector(t *testing.T) {
	var buf bytes.Buffer
	em := emit.New(&buf, "", "node-1")
	// 与黄金向量 sched_runqlat_ok 同构：labels {pid, comm}，值 1234ns。
	if err := em.EmitEvent("sched.runqlat", 1234, bpfevent.EventOptions{
		Labels: map[string]any{"pid": 42, "comm": "ffmpeg"},
	}); err != nil {
		t.Fatalf("EmitEvent: %v", err)
	}
	line := strings.TrimSpace(buf.String())
	if err := bpfevent.ValidateEvent([]byte(line)); err != nil {
		t.Fatalf("输出事件未通过黄金向量校验器: %v\nline=%s", err, line)
	}
}

// ---- #61 容器富化（fixture enricher） ----

// fixtureEnricher 是容器富化假件：只解析显式登记的 pid。
type fixtureEnricher map[uint32]map[string]any

func (f fixtureEnricher) Labels(pid uint32) map[string]any { return f[pid] }

// schedContainerFixture 返回 pid 42 的容器标签（与 internal/cri 同键名）。
func schedContainerFixture() fixtureEnricher {
	return fixtureEnricher{42: {
		"container_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"namespace":    "prod",
		"pod_name":     "web-7f9d",
		"pod_uid":      "11111111-2222-3333-4444-555555555555",
	}}
}

// schedWindow 构造带 Top 进程的窗口快照（Top[0].PID = 42）。
func schedWindow() windowStats {
	end := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	hist := make([]uint64, histolog.MaxSlots)
	hist[4] = 10
	return windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		Hist:        hist,
		PerCPUHist:  [][]uint64{hist},
		Counters:    schedCpuCounters{Switches: 1500},
		Procs:       map[uint32]schedProcStat{},
		Top:         []procTop{{PID: 42, Comm: "ffmpeg", WaitNS: 160, WaitCount: 10}},
	}
}

// TestEmitWindowContainerLabels 事件标签与 top 条目都带上 Top-1 进程的容器标签。
func TestEmitWindowContainerLabels(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-test-1")
	p.SetContainerEnricher(schedContainerFixture())

	if err := p.emitWindow(schedWindow()); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	if len(fe.histogram) != 1 {
		t.Fatalf("应发射 1 条直方图批次: %d", len(fe.histogram))
	}
	row := fe.histogram[0]
	for _, k := range []string{"container_id", "namespace", "pod_name", "pod_uid"} {
		if _, ok := row.labels[k]; !ok {
			t.Fatalf("事件标签缺少 %s: %v", k, row.labels)
		}
	}
	if row.labels["namespace"] != "prod" || row.labels["top_pid"] != uint32(42) {
		t.Fatalf("标签值错误: %v", row.labels)
	}
	// artifact 的 top 条目按各自 pid 也带容器标签。
	top, ok := row.extra["top"].([]map[string]any)
	if !ok || len(top) != 1 {
		t.Fatalf("extra.top 形态错误: %v", row.extra["top"])
	}
	if top[0]["container_id"] == nil {
		t.Fatalf("top 条目缺少容器标签: %v", top[0])
	}
	if err := bpfevent.ValidateEventMap(mustBatchEvent(t, row)); err != nil {
		t.Fatalf("带容器标签的事件未过契约校验: %v", err)
	}
}

// TestEmitWindowNoEnricher 富化器缺席（无 CRI socket / 探针关闭）时：
// 容器键缺席但事件照常产出，绝不崩、绝不猜。
func TestEmitWindowNoEnricher(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-test-1") // 不注入富化器

	if err := p.emitWindow(schedWindow()); err != nil {
		t.Fatalf("富化器缺席时事件应照常产出: %v", err)
	}
	if len(fe.histogram) != 1 {
		t.Fatalf("应发射 1 条直方图批次: %d", len(fe.histogram))
	}
	row := fe.histogram[0]
	if _, ok := row.labels["top_pid"]; !ok {
		t.Fatalf("top_pid 与富化无关，应保留: %v", row.labels)
	}
	for _, k := range []string{"container_id", "namespace", "pod_name", "pod_uid"} {
		if _, ok := row.labels[k]; ok {
			t.Fatalf("富化器缺席不得出现容器键 %s: %v", k, row.labels)
		}
	}
}

// TestEmitWindowUnresolvedOmits 宿主进程（未解析）→ 容器键整体缺席。
func TestEmitWindowUnresolvedOmits(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, "agent-test-1")
	p.SetContainerEnricher(fixtureEnricher{}) // 一个 pid 都解析不了

	st := schedWindow()
	st.Top[0].PID = 7 // 宿主 pid
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	row := fe.histogram[0]
	if row.labels["top_pid"] != uint32(7) {
		t.Fatalf("top_pid 应保留: %v", row.labels)
	}
	if _, ok := row.labels["container_id"]; ok {
		t.Fatalf("未解析不得合入容器标签: %v", row.labels)
	}
}

// mustBatchEvent 把直方图批次还原成契约事件（标签过校验器用）。
func mustBatchEvent(t *testing.T, row histRow) map[string]any {
	t.Helper()
	ev, err := bpfevent.HistogramBatchEvent(row.histJSON, row.kind, "2026-12-13T08:00:00Z", "ref-1")
	if err != nil {
		t.Fatalf("构造批次事件: %v", err)
	}
	return ev
}
