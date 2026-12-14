package blockio

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/histolog"
)

// fakeEmitter 捕获探针发射的全部记录。
type fakeEmitter struct {
	histogram []histRow
	records   []map[string]any
	artifacts []artifactRow
}

type histRow struct {
	kind     string
	histJSON []byte
	labels   map[string]any
	extra    map[string]any
}

type artifactRow struct {
	kind         string
	value        float64
	opts         bpfevent.EventOptions
	artifactName string
	artifact     map[string]any
}

func (f *fakeEmitter) EmitEvent(kind string, value float64, opts bpfevent.EventOptions) error {
	return nil
}

func (f *fakeEmitter) EmitHistogramBatch(kind string, histogramJSON []byte, opts bpfevent.EventOptions, extra map[string]any) error {
	f.histogram = append(f.histogram, histRow{kind: kind, histJSON: histogramJSON, labels: opts.Labels, extra: extra})
	return nil
}

func (f *fakeEmitter) EmitEventArtifactBatch(kind string, value float64, opts bpfevent.EventOptions, artifactName string, artifact map[string]any) error {
	f.artifacts = append(f.artifacts, artifactRow{
		kind: kind, value: value, opts: opts, artifactName: artifactName, artifact: artifact,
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

// encodeSlowIO 构造与 C 侧 blk_slow_io_event 布局一致的原始样本。
func encodeSlowIO(t *testing.T, evt SlowIOEvent) []byte {
	t.Helper()
	raw := make([]byte, slowIOEventSize)
	bo := binary.LittleEndian
	bo.PutUint64(raw[0:8], evt.TsNS)
	bo.PutUint32(raw[8:12], evt.Dev)
	bo.PutUint32(raw[12:16], evt.Bytes)
	bo.PutUint32(raw[16:20], evt.DeltaUS)
	bo.PutUint32(raw[20:24], evt.Tgid)
	raw[24] = evt.Dir
	raw[25] = evt.Contended
	copy(raw[26:42], evt.Comm)
	return raw
}

// TestDecodeSlowIOLayout 校验慢 IO 事件解码与 golden 形态（与 C 结构逐字段对应）。
func TestDecodeSlowIOLayout(t *testing.T) {
	evt := SlowIOEvent{
		TsNS: 12345, Dev: (254 << 20) | 1, Bytes: 4096, DeltaUS: 250000,
		Tgid: 4321, Dir: 1, Contended: 1, Comm: "fio",
	}
	got, err := decodeSlowIO(encodeSlowIO(t, evt))
	if err != nil {
		t.Fatalf("decodeSlowIO: %v", err)
	}
	if got != evt {
		t.Fatalf("往返不一致: %+v vs %+v", got, evt)
	}
	if _, err := decodeSlowIO(make([]byte, slowIOEventSize-1)); err == nil {
		t.Fatal("长度漂移应报错")
	}
	// comm NUL 截断。
	raw := encodeSlowIO(t, SlowIOEvent{Comm: "fio"})
	copy(raw[26:42], []byte("fio\x00rest"))
	got, err = decodeSlowIO(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Comm != "fio" {
		t.Fatalf("comm 应 NUL 截断，got %q", got.Comm)
	}
}

// TestFormatDev 校验 dev_t 编码解析（major=dev>>20, minor=dev&0xFFFFF）。
func TestFormatDev(t *testing.T) {
	if got := formatDev((8 << 20) | 0); got != "8:0" {
		t.Fatalf("formatDev(8:0) = %q", got)
	}
	if got := formatDev((254 << 20) | 1); got != "254:1" {
		t.Fatalf("formatDev(254:1) = %q", got)
	}
	if got := formatDev((259 << 20) | (1 << 12)); got != "259:4096" {
		t.Fatalf("formatDev(259:4096) = %q", got)
	}
}

// TestAggregateDev 校验 per-CPU 设备聚合。
func TestAggregateDev(t *testing.T) {
	slots := func(vals map[int]uint64) [32]uint64 {
		var a [32]uint64
		for i, v := range vals {
			a[i] = v
		}
		return a
	}
	perCPU := []blockioDevAgg{
		{Slots: slots(map[int]uint64{3: 4}), RdIos: 2, RdBytes: 8192, Errors: 2, RdErrs: 2},
		{Slots: slots(map[int]uint64{3: 1, 20: 1}), WrIos: 3, WrBytes: 12288, Errors: 1, WrErrs: 1},
	}
	got := aggregateDev(perCPU)
	if got.Slots[3] != 5 || got.Slots[20] != 1 {
		t.Fatalf("slot 聚合错误: %v", got.Slots)
	}
	if got.RdIos != 2 || got.RdBytes != 8192 || got.WrIos != 3 || got.WrBytes != 12288 {
		t.Fatalf("吞吐聚合错误: %+v", got)
	}
	// #44：错误计数跨 CPU 汇总（读/写方向分列）。
	if got.Errors != 3 || got.RdErrs != 2 || got.WrErrs != 1 {
		t.Fatalf("错误聚合错误: errors=%d rd=%d wr=%d", got.Errors, got.RdErrs, got.WrErrs)
	}
}

// TestAggregateCounters 校验计数器聚合。
func TestAggregateCounters(t *testing.T) {
	got := aggregateCounters([]blockioBlkCounters{
		{Issues: 10, Completes: 8, CompletesNoStart: 1, RqFull: 2, SlowEmitted: 3, SlowDropped: 4, Errors: 1, KeyCollisions: 5},
		{Issues: 5, Completes: 6, CompletesNoStart: 0, RqFull: 0, SlowEmitted: 1, SlowDropped: 2, Errors: 0, KeyCollisions: 2},
	})
	if got.Issues != 15 || got.Completes != 14 || got.CompletesNoStart != 1 ||
		got.RqFull != 2 || got.SlowEmitted != 4 || got.SlowDropped != 6 || got.Errors != 1 ||
		got.KeyCollisions != 7 {
		t.Fatalf("计数器聚合错误: %+v", got)
	}
}

// TestEmitWindowContract 校验每设备 blockio.latency 批次事件满足契约。
func TestEmitWindowContract(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, 100*time.Millisecond, "agent-b1")

	end := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	slots := make([]uint64, histolog.MaxSlots)
	slots[12] = 20 // 全部落在 (2048µs, 4096µs] → p99 桶上界 4096µs
	st := windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		Devs: []devAgg{{
			Dev: (254 << 20) | 1,
			Agg: DevStats{Slots: slots, RdIos: 12, RdBytes: 49152, WrIos: 8, WrBytes: 32768},
		}},
		DevKeys: []uint32{(254 << 20) | 1},
		Counters: blockioBlkCounters{
			Issues: 20, Completes: 20, SlowEmitted: 2, SlowDropped: 1,
		},
		OrphansCleaned: 3,
	}
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}

	// 本地统计记录。
	var stats map[string]any
	for _, r := range fe.records {
		if r["record"] == "blockio.stats" {
			stats = r
			break
		}
	}
	if stats == nil {
		t.Fatalf("缺少 blockio.stats 记录")
	}
	if v, ok := stats["iops"].(float64); !ok || v != 20.0/15.0 {
		t.Fatalf("iops 应为 20/15，got %v", stats["iops"])
	}
	if v, ok := stats["key_collisions"].(uint64); !ok || v != 0 {
		t.Fatalf("stats 应带 key_collisions 计数，got %v", stats["key_collisions"])
	}

	// 契约事件。
	if len(fe.histogram) != 1 {
		t.Fatalf("应发射 1 条批次，got %d", len(fe.histogram))
	}
	row := fe.histogram[0]
	if row.kind != "blockio.latency" {
		t.Fatalf("kind = %s", row.kind)
	}
	if err := bpfevent.ValidateHistogram(row.histJSON); err != nil {
		t.Fatalf("直方图未通过契约校验: %v", err)
	}
	event, err := bpfevent.HistogramBatchEvent(row.histJSON, row.kind, "2026-12-13T09:00:00Z", "ref")
	if err != nil {
		t.Fatalf("构造批次事件失败: %v", err)
	}
	if err := bpfevent.ValidateEventMap(event); err != nil {
		t.Fatalf("事件未通过契约校验: %v", err)
	}
	if v, _ := event["value"].(float64); v != 4096 {
		t.Fatalf("p99 桶上界应为 4096µs，got %v", event["value"])
	}
	for _, k := range []string{"dev", "dev_name", "quality", "agent_id", "iops", "rd_ios", "wr_bytes", "window_end"} {
		if _, ok := row.labels[k]; !ok {
			t.Fatalf("labels 缺少 %s: %v", k, row.labels)
		}
	}
	if row.labels["dev"] != "254:1" {
		t.Fatalf("dev 标签应为 254:1，got %v", row.labels["dev"])
	}
	// 无撞键窗口必须是 valid 且不带降级原因。
	if row.labels["quality"] != features.QualityValid {
		t.Fatalf("无撞键窗口 quality 应为 valid，got %v", row.labels["quality"])
	}
	if _, ok := row.labels["degraded_reason"]; ok {
		t.Fatalf("无撞键窗口不应有 degraded_reason: %v", row.labels)
	}

	// histJSON 冗余校验：批次内容确实是微秒单位的累计桶。
	dec := json.NewDecoder(bytes.NewReader(row.histJSON))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		t.Fatal(err)
	}
	if got, _ := bpfevent.HistogramSummaryOf(obj); got.TotalCount != 20 {
		t.Fatalf("总样本数应为 20，got %d", got.TotalCount)
	}
}

// TestCheckDecision 校验能力决策与报告缓存。
func TestCheckDecision(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 0, 0, "agent-b1")

	bad := features.Report{Checks: []features.Check{
		{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: features.CheckTracepoint, OK: false, Detail: "denied"},
		{Name: features.CheckRingbuf, OK: false, Detail: "missing"},
	}}
	if d := p.Check(bad); d.Enabled || !strings.Contains(d.Reason, "prog_tracepoint") {
		t.Fatalf("能力不足应禁用：%+v", d)
	}

	good := features.Report{Checks: []features.Check{
		{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: features.CheckTracepoint, OK: true, Detail: "ok"},
		{Name: features.CheckRingbuf, OK: true, Detail: "ok"},
	}}
	d := p.Check(good)
	if !d.Enabled || d.Transport != features.TransportRingbuf {
		t.Fatalf("能力齐备应启用且走 ringbuf：%+v", d)
	}

	noRB := features.Report{Checks: []features.Check{
		{Name: features.CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: features.CheckTracepoint, OK: true, Detail: "ok"},
		{Name: features.CheckRingbuf, OK: false, Detail: "kernel < 5.8"},
	}}
	if d := p.Check(noRB); d.Enabled || !strings.Contains(d.Reason, "map_ringbuf") {
		t.Fatalf("无 ringbuf 应禁用并说明：%+v", d)
	}
}

// TestDeviceNameFallback 校验非 Linux 平台的设备名回退（maj:min）。
func TestDeviceNameFallback(t *testing.T) {
	if got := resolveDevName((254 << 20) | 1); got == "" {
		t.Fatal("回退值不能为空")
	}
}

// ---- #46 配对状态机模拟（scripted event sequences → 直方图/计数器断言） ----

// pairingSim 是 blockio_kern.c 配对状态机的镜像实现：BPF C 无法在宿主单测里
// 直接驱动，此处按同一语义（keep-earliest、撞键计数、首个 complete 消费快照）
// 复刻事件序列 → 断言直方图桶与计数器。C 侧改动必须同步本实现。
type simEntry struct {
	ts        uint64 // issue 时刻（ns）
	contended bool   // 快照被同扇区并发 issue 撞过
}

type pairingSim struct {
	entries    map[rqKey]simEntry
	issues     uint64
	completes  uint64
	paired     uint64
	noStart    uint64
	collisions uint64
	lats       []uint64 // 配对成功延迟（ns）
}

func newPairingSim() *pairingSim {
	return &pairingSim{entries: map[rqKey]simEntry{}}
}

// issue 对应 tp_block_rq_issue：同键已有在途 → keep-earliest 并计撞键。
func (s *pairingSim) issue(ts uint64, key rqKey) {
	s.issues++
	if e, ok := s.entries[key]; ok {
		s.collisions++
		e.contended = true
		s.entries[key] = e // 保留最早 ts
		return
	}
	s.entries[key] = simEntry{ts: ts}
}

// complete 对应 tp_block_rq_complete：首个 complete 消费快照，其余计 noStart。
func (s *pairingSim) complete(ts uint64, key rqKey) (paired bool, latNS uint64, contended bool) {
	s.completes++
	e, ok := s.entries[key]
	if !ok {
		s.noStart++
		return false, 0, false
	}
	delete(s.entries, key)
	s.paired++
	latNS = ts - e.ts
	s.lats = append(s.lats, latNS)
	return true, latNS, e.contended
}

// histOf 把配对延迟（ns）换算成 µs 后落入 log2 桶（与 C 侧完成路径一致）。
func (s *pairingSim) histOf() []uint64 {
	slots := make([]uint64, histolog.MaxSlots)
	for _, ns := range s.lats {
		slots[histolog.Log2Slot(ns/1000)]++
	}
	return slots
}

var simKey = rqKey{Dev: (254 << 20) | 1, Sector: 42}

// TestPairingSimSequentialRewrite：顺序重写同扇区（无并发）——每轮精确配对。
func TestPairingSimSequentialRewrite(t *testing.T) {
	s := newPairingSim()
	for i := uint64(0); i < 3; i++ {
		base := i * 1_000_000_000
		s.issue(base, simKey)
		if paired, lat, contended := s.complete(base+50_000, simKey); !paired || lat != 50_000 || contended {
			t.Fatalf("第 %d 轮应精确配对 50µs 且未撞键: paired=%v lat=%d contended=%v", i, paired, lat, contended)
		}
	}
	if s.collisions != 0 || s.noStart != 0 || s.paired != 3 {
		t.Fatalf("顺序重写不应有撞键/丢配对: %+v", s)
	}
	slots := s.histOf()
	if slots[histolog.Log2Slot(50)] != 3 {
		t.Fatalf("直方图应 3 样本落 50µs 桶: %v", slots)
	}
}

// TestPairingSimConcurrentSameSector：并发同扇区在途——首个 complete 拿走
// 最先 issue 的快照（正确伙伴），第二个 complete 无快照可配（noStart），
// 撞键计数=1（用户态据此降级）。
func TestPairingSimConcurrentSameSector(t *testing.T) {
	s := newPairingSim()
	s.issue(0, simKey)               // A: t=0
	s.issue(100_000, simKey)         // B: t=100µs（撞键，keep A 的 ts）
	if s.collisions != 1 {
		t.Fatalf("撞键应计 1，got %d", s.collisions)
	}
	if paired, lat, contended := s.complete(300_000, simKey); !paired || lat != 300_000 || !contended {
		t.Fatalf("首个 complete 应配 A 的 300µs 且标 contended: paired=%v lat=%d contended=%v", paired, lat, contended)
	}
	if paired, _, _ := s.complete(500_000, simKey); paired {
		t.Fatal("第二个 complete 应无快照（伙伴已被消费）")
	}
	if s.paired != 1 || s.noStart != 1 || s.collisions != 1 {
		t.Fatalf("并发同扇区计数错误: paired=%d noStart=%d collisions=%d", s.paired, s.noStart, s.collisions)
	}
	// 直方图恰 1 个样本（绝不因撞键凭空多出/错位样本）。
	if got := s.histOf()[histolog.Log2Slot(300)]; got != 1 {
		t.Fatalf("直方图 300µs 桶应为 1，got %d", got)
	}
}

// TestPairingSimPartialCompletion：一次 issue 多轮 complete（blk_update_request
// 每轮完成都触发 trace_block_rq_complete）——首轮配对，其余轮 noStart。
func TestPairingSimPartialCompletion(t *testing.T) {
	s := newPairingSim()
	s.issue(0, simKey)
	if paired, lat, _ := s.complete(100_000, simKey); !paired || lat != 100_000 {
		t.Fatalf("首轮完成应配对 100µs: paired=%v lat=%d", paired, lat)
	}
	if paired, _, _ := s.complete(1_000_000, simKey); paired {
		t.Fatal("后续完成轮不应再配对")
	}
	if s.paired != 1 || s.noStart != 1 || s.collisions != 0 {
		t.Fatalf("部分完成计数错误: %+v", s)
	}
}

// TestPairingSimRequeue：同一请求 requeue 后再次 issue——keep-earliest 使
// 延迟从首次 issue 起算（请求全生命周期），撞键可观测。
func TestPairingSimRequeue(t *testing.T) {
	s := newPairingSim()
	s.issue(0, simKey)
	s.issue(200_000, simKey) // requeue 再发
	if s.collisions != 1 {
		t.Fatalf("重发应计撞键 1，got %d", s.collisions)
	}
	if paired, lat, contended := s.complete(700_000, simKey); !paired || lat != 700_000 || !contended {
		t.Fatalf("延迟应从首次 issue 起算 700µs: paired=%v lat=%d contended=%v", paired, lat, contended)
	}
}

// TestPairingSimOutOfOrderCompletes：完成乱序（B 先于 A）——伙伴归属不确定，
// 配对必须带 contended 标（用户态逐条降级），另一条进 noStart，绝不静默。
func TestPairingSimOutOfOrderCompletes(t *testing.T) {
	s := newPairingSim()
	s.issue(0, simKey)       // A
	s.issue(10_000, simKey)  // B（撞键）
	if paired, lat, contended := s.complete(30_000, simKey); !paired || lat != 30_000 || !contended {
		t.Fatalf("乱序 complete 应配对但标 contended（近似）: paired=%v lat=%d contended=%v", paired, lat, contended)
	}
	if paired, _, contended := s.complete(100_000, simKey); paired || contended {
		t.Fatalf("被消费后的 complete 应 noStart: paired=%v contended=%v", paired, contended)
	}
	if s.noStart != 1 || s.collisions != 1 {
		t.Fatalf("乱序完成计数错误: %+v", s)
	}
}

// TestEmitWindowPairingDegraded：窗口内撞键 > 0 → 直方图事件显式降级
// （quality=degraded + degraded_reason），stats 带 key_collisions；绝不静默。
func TestEmitWindowPairingDegraded(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, 100*time.Millisecond, "agent-b1")

	end := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	slots := make([]uint64, histolog.MaxSlots)
	slots[histolog.Log2Slot(300)] = 2
	st := windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		Devs: []devAgg{{
			Dev: (254 << 20) | 1,
			Agg: DevStats{Slots: slots, RdIos: 2, RdBytes: 8192},
		}},
		DevKeys:  []uint32{(254 << 20) | 1},
		Counters: blockioBlkCounters{Issues: 3, Completes: 3, CompletesNoStart: 1, KeyCollisions: 2},
	}
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	var stats map[string]any
	for _, r := range fe.records {
		if r["record"] == "blockio.stats" {
			stats = r
			break
		}
	}
	if stats == nil || stats["key_collisions"] != uint64(2) {
		t.Fatalf("stats 应带 key_collisions=2: %+v", stats)
	}
	if len(fe.histogram) != 1 {
		t.Fatalf("应发射 1 条直方图，got %d", len(fe.histogram))
	}
	row := fe.histogram[0]
	if row.labels["quality"] != qualityDegraded {
		t.Fatalf("撞键窗口 quality 应为 degraded，got %v", row.labels["quality"])
	}
	reason, _ := row.labels["degraded_reason"].(string)
	if !strings.Contains(reason, "2") {
		t.Fatalf("degraded_reason 应含撞键次数: %q", reason)
	}
	// 降级事件仍须通过契约校验（quality/reason 是 labels，合法）。
	if err := bpfevent.ValidateHistogram(row.histJSON); err != nil {
		t.Fatalf("降级直方图未过契约校验: %v", err)
	}
}

// ---- #44 blockio.error 坏盘预警（事件契约 / 扇区桶 / 限速 / hot_bucket） ----

// errWindow 构造带错误的窗口快照：dev=254:1，3 次错误（读2写1），
// 同一 1MiB 桶（bucket=1280 → 扇区 2621440 起）3 次 + 另一桶 1 次。
func errWindow(end time.Time) windowStats {
	dev := uint32((254 << 20) | 1)
	return windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		Devs: []devAgg{{
			Dev: dev,
			Agg: DevStats{Errors: 4, RdErrs: 3, WrErrs: 1},
		}},
		DevKeys:  []uint32{dev},
		Counters: blockioBlkCounters{Issues: 10, Completes: 10, Errors: 4},
		ErrBuckets: map[bucketKey]uint64{
			{Dev: dev, Bucket: 1280}: 3,
			{Dev: dev, Bucket: 2048}: 1,
		},
		ErrSamples: []ErrSample{
			{TsNS: 1, Sector: 2621440, Dev: dev, Error: 5, Dir: "read", Comm: "fio"},
		},
	}
}

// TestEmitErrorEventContract 校验 blockio.error 事件与 blockio.errors
// 产物行：契约校验通过、按设备聚合标签齐全、桶 top-N 与明细采样进产物。
func TestEmitErrorEventContract(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, 100*time.Millisecond, "agent-b1")

	end := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	st := errWindow(end)
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}

	if len(fe.artifacts) != 1 {
		t.Fatalf("应发射 1 条 blockio.error 批次，got %d", len(fe.artifacts))
	}
	row := fe.artifacts[0]
	if row.kind != KindError || row.artifactName != "blockio.errors" {
		t.Fatalf("kind/artifactName = %s/%s", row.kind, row.artifactName)
	}
	if row.value != 4 {
		t.Fatalf("value 应为窗口错误数 4，got %v", row.value)
	}
	// 事件必须通过共享契约校验（blockio.error 在命名表内，unit=count）。
	event, err := bpfevent.NewEventNow(row.kind, row.value, row.opts)
	if err != nil {
		t.Fatalf("构造 blockio.error 事件失败: %v", err)
	}
	if err := bpfevent.ValidateEventMap(event); err != nil {
		t.Fatalf("事件未过契约校验: %v", err)
	}
	if event["unit"] != "count" {
		t.Fatalf("unit 应为 count，got %v", event["unit"])
	}
	labels := row.opts.Labels
	for _, k := range []string{"dev", "dev_name", "errors", "rd_errs", "wr_errs", "window_start", "window_end", "quality"} {
		if _, ok := labels[k]; !ok {
			t.Fatalf("labels 缺少 %s: %v", k, labels)
		}
	}
	if labels["dev"] != "254:1" || labels["errors"] != uint64(4) ||
		labels["rd_errs"] != uint64(3) || labels["wr_errs"] != uint64(1) {
		t.Fatalf("按设备聚合标签错误: %v", labels)
	}
	// 产物行：top-N 桶（含扇区区段与累计）+ 明细采样。
	if row.artifact["dev"] != "254:1" {
		t.Fatalf("产物 dev 错误: %v", row.artifact)
	}
	buckets, ok := row.artifact["buckets"].([]map[string]any)
	if !ok || len(buckets) != 2 {
		t.Fatalf("buckets 应为 2 条 top-N，got %v", row.artifact["buckets"])
	}
	if buckets[0]["bucket"] != uint32(1280) || buckets[0]["count"] != uint64(3) {
		t.Fatalf("top-1 桶应为 1280×3: %v", buckets[0])
	}
	if buckets[0]["start_sector"] != uint64(1280)<<errBucketShift {
		t.Fatalf("start_sector 应为 bucket<<%d: %v", errBucketShift, buckets[0])
	}
	samples, ok := row.artifact["samples"].([]map[string]any)
	if !ok || len(samples) != 1 {
		t.Fatalf("samples 应 1 条，got %v", row.artifact["samples"])
	}
	if samples[0]["comm"] != "fio" || samples[0]["error"] != int32(5) || samples[0]["dir"] != "read" {
		t.Fatalf("采样明细错误: %v", samples[0])
	}
	// 无历史累计（首窗口 3 次 < 阈值 4）时不应有 hot_bucket。
	if _, ok := labels["hot_bucket"]; ok {
		t.Fatalf("未达阈值不应有 hot_bucket: %v", labels)
	}
	// stats 记录带上本窗口发射计数。
	var stats map[string]any
	for _, r := range fe.records {
		if r["record"] == "blockio.stats" {
			stats = r
		}
	}
	if stats == nil || stats["error_events_emitted"] != 1 || stats["error_events_dropped"] != 0 {
		t.Fatalf("stats 应带 error_events_emitted=1: %+v", stats)
	}
}

// TestEmitErrorEventNoErrorsQuiet：无错误窗口不发射 blockio.error。
func TestEmitErrorEventNoErrorsQuiet(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, 100*time.Millisecond, "agent-b1")
	end := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	st := windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		Devs:        []devAgg{{Dev: (254 << 20) | 1, Agg: DevStats{RdIos: 5, RdBytes: 4096}}},
		DevKeys:     []uint32{(254 << 20) |  1},
		Counters:    blockioBlkCounters{Issues: 5, Completes: 5},
	}
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	if len(fe.artifacts) != 0 {
		t.Fatalf("无错误不应发射 blockio.error，got %d", len(fe.artifacts))
	}
}

// TestErrTokenBucketRateLimit：令牌桶容量 5、每秒回填 1——突发打空后
// 抑制，随时间回填恢复（与 blockio.slow 同款防风暴语义）。
func TestErrTokenBucketRateLimit(t *testing.T) {
	p := New(&fakeEmitter{}, 15*time.Second, 100*time.Millisecond, "a")
	base := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	dev := uint32((254 << 20) | 1)

	// 新设备首发：直接放行并扣 1（余 4）。
	for i := 0; i < 5; i++ {
		if !p.takeErrToken(dev, base) {
			t.Fatalf("第 %d 枚令牌应放行", i)
		}
	}
	// 打空后同刻再取应抑制。
	if p.takeErrToken(dev, base) {
		t.Fatal("令牌耗尽应抑制")
	}
	// 3 秒后回填 3 枚。
	now := base.Add(3 * time.Second)
	got := 0
	for i := 0; i < 3; i++ {
		if p.takeErrToken(dev, now) {
			got++
		}
	}
	if got != 3 {
		t.Fatalf("3 秒应回填 3 枚，got %d", got)
	}
	// 回填封顶 5：长时间后一次最多取 5。
	later := base.Add(time.Hour)
	got = 0
	for i := 0; i < 8; i++ {
		if p.takeErrToken(dev, later) {
			got++
		}
	}
	if got != errTokenCap {
		t.Fatalf("回填封顶 %d，got %d", errTokenCap, got)
	}
}

// TestHotBucketRangeAndCumBounds：累计 ≥ 阈值才出 hot_bucket 区段标签；
// 每设备桶数与设备数双上限淘汰保证有界。
func TestHotBucketRangeAndCumBounds(t *testing.T) {
	p := New(&fakeEmitter{}, 15*time.Second, 100*time.Millisecond, "a")
	dev := uint32((254 << 20) | 1)

	// 单窗口 3 次 < 阈值 4 → 无标签。
	p.addErrCum(dev, map[bucketKey]uint64{{Dev: dev, Bucket: 1280}: 3})
	if got := p.hotBucketRange(dev); got != "" {
		t.Fatalf("未达阈值不应有 hot_bucket，got %q", got)
	}
	// 再来 1 次 → 累计 4 达阈值，标签为该桶扇区区段。
	p.addErrCum(dev, map[bucketKey]uint64{{Dev: dev, Bucket: 1280}: 1})
	want := strconv.FormatUint(1280<<errBucketShift, 10) + "-" +
		strconv.FormatUint(1280<<errBucketShift+2047, 10)
	if got := p.hotBucketRange(dev); got != want {
		t.Fatalf("hot_bucket = %q, want %q", got, want)
	}

	// 每设备桶数上限：灌入超过 errCumBucketsPerDev 个桶，表必须有界且
	// 高频桶存活（淘汰计数最低者）。
	for b := uint32(0); b < errCumBucketsPerDev+50; b++ {
		p.addErrCum(dev, map[bucketKey]uint64{{Dev: dev, Bucket: b}: 1})
	}
	if n := len(p.errCum[dev]); n > errCumBucketsPerDev {
		t.Fatalf("每设备桶数应 ≤%d，got %d", errCumBucketsPerDev, n)
	}
	if p.errCum[dev][1280] == 0 {
		t.Fatal("高频桶不应被逐出")
	}

	// 设备数上限：灌入超过 errCumMaxDev 台设备后必须有界。
	for d := uint32(1); d <= errCumMaxDev+10; d++ {
		p.addErrCum(d, map[bucketKey]uint64{{Dev: d, Bucket: 0}: 1})
	}
	if n := len(p.errCum); n > errCumMaxDev {
		t.Fatalf("设备数应 ≤%d，got %d", errCumMaxDev, n)
	}
}

// ---- #61 容器富化（fixture enricher） ----

// fixtureEnricher 是容器富化假件：只解析显式登记的 pid。
type fixtureEnricher map[uint32]map[string]any

func (f fixtureEnricher) Labels(pid uint32) map[string]any { return f[pid] }

// blockioContainerFixture 返回 pid 4242 的容器标签（与 internal/cri 同键名）。
func blockioContainerFixture() fixtureEnricher {
	return fixtureEnricher{4242: {
		"container_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"namespace":    "prod",
		"pod_name":     "web-7f9d",
		"pod_uid":      "11111111-2222-3333-4444-555555555555",
	}}
}

// TestSlowFieldsContainerLabels blockio.slow 记录按事件自带的 tgid 落容器标签。
func TestSlowFieldsContainerLabels(t *testing.T) {
	evt := SlowIOEvent{Dev: (254 << 20) | 1, Bytes: 4096, DeltaUS: 250000, Tgid: 4242, Dir: 1}

	p := New(&fakeEmitter{}, 15*time.Second, 100*time.Millisecond, "agent-b1")
	p.SetContainerEnricher(blockioContainerFixture())
	got := p.slowFields(evt)
	if got["pid"] != uint32(4242) {
		t.Fatalf("pid = %v", got["pid"])
	}
	for _, k := range []string{"container_id", "namespace", "pod_name", "pod_uid"} {
		if _, ok := got[k]; !ok {
			t.Fatalf("blockio.slow 缺少容器键 %s: %v", k, got)
		}
	}

	// 富化器缺席 → 事件字段照常，容器键整体缺席。
	p2 := New(&fakeEmitter{}, 15*time.Second, 100*time.Millisecond, "agent-b1")
	got2 := p2.slowFields(evt)
	if len(got2) == 0 || got2["pid"] != uint32(4242) {
		t.Fatalf("富化器缺席应照常产出记录: %v", got2)
	}
	if _, ok := got2["container_id"]; ok {
		t.Fatalf("富化器缺席不得出现容器键: %v", got2)
	}

	// 宿主进程（未解析）→ 同样不合入。
	p3 := New(&fakeEmitter{}, 15*time.Second, 100*time.Millisecond, "agent-b1")
	p3.SetContainerEnricher(fixtureEnricher{})
	got3 := p3.slowFields(evt)
	if _, ok := got3["container_id"]; ok {
		t.Fatalf("未解析不得合入容器标签: %v", got3)
	}
}

// TestEmitWindowTopSlowPidLabels blockio.latency 事件带每设备慢 IO Top-1 的
// pid 与容器标签（#61：设备级聚合由此获得 pid 维度）。
func TestEmitWindowTopSlowPidLabels(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, 100*time.Millisecond, "agent-b1")
	p.SetContainerEnricher(blockioContainerFixture())

	// 本窗口该设备 3 条慢 IO 全部来自 pid 4242（另一 pid 1 条，取 Top-1）。
	dev := uint32((254 << 20) | 1)
	p.observeSlow(dev, 4242)
	p.observeSlow(dev, 4242)
	p.observeSlow(dev, 4242)
	p.observeSlow(dev, 7)

	end := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	slots := make([]uint64, histolog.MaxSlots)
	slots[12] = 20
	st := windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		Devs: []devAgg{{
			Dev: dev,
			Agg: DevStats{Slots: slots, RdIos: 12, RdBytes: 49152},
		}},
		DevKeys:  []uint32{dev},
		Counters: blockioBlkCounters{Issues: 12, Completes: 12},
	}
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	if len(fe.histogram) != 1 {
		t.Fatalf("应发射 1 条批次: %d", len(fe.histogram))
	}
	row := fe.histogram[0]
	if row.labels["top_pid"] != uint32(4242) {
		t.Fatalf("top_pid 应为 4242（3 > 1）: %v", row.labels)
	}
	if row.labels["top_slow_count"] != uint64(3) {
		t.Fatalf("top_slow_count = %v", row.labels["top_slow_count"])
	}
	for _, k := range []string{"container_id", "namespace", "pod_name", "pod_uid"} {
		if _, ok := row.labels[k]; !ok {
			t.Fatalf("blockio.latency 缺少容器键 %s: %v", k, row.labels)
		}
	}
	// 快照已清零：下一窗口不再重复归因。
	if tops := p.snapshotSlowTop(); len(tops) != 0 {
		t.Fatalf("快照后应清零: %v", tops)
	}
}

// TestEmitWindowTopSlowNoEnricher 富化器缺席：top_pid 维度仍在，容器键缺席。
func TestEmitWindowTopSlowNoEnricher(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, 100*time.Millisecond, "agent-b1")
	dev := uint32((254 << 20) | 1)
	p.observeSlow(dev, 4242)

	end := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	slots := make([]uint64, histolog.MaxSlots)
	slots[12] = 5
	st := windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		Devs:        []devAgg{{Dev: dev, Agg: DevStats{Slots: slots, RdIos: 5}}},
		DevKeys:     []uint32{dev},
	}
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	row := fe.histogram[0]
	if row.labels["top_pid"] != uint32(4242) {
		t.Fatalf("top_pid 与富化无关，应保留: %v", row.labels)
	}
	if _, ok := row.labels["container_id"]; ok {
		t.Fatalf("富化器缺席不得出现容器键: %v", row.labels)
	}
}

// ---- #71 三段定位（Q2G/Q2D/D2C）与 IO 大小分布 ----

// stageSlots 构造落在指定微秒值上的 log2 槽计数（单样本）。
func stageSlots(us uint64) []uint64 {
	s := make([]uint64, histolog.MaxSlots)
	s[histolog.Log2Slot(us)] = 1
	return s
}

// stageDevAgg 构造三段+大小分布全有样本的设备聚合。
func stageDevAgg(dev uint32) DevStats {
	return DevStats{
		Slots:      stageSlots(1000),
		Q2GSlots:   stageSlots(300),  // → slot 9，le=512µs
		Q2DSlots:   stageSlots(700),  // → slot 10，le=1024µs
		D2CSlots:   stageSlots(5000), // → slot 13，le=8192µs
		SizeSlots: stageSlots(3000), // 字节 3000 → slot 12，le=4096
		RdIos:     4,
		RdBytes:   16384,
	}
}

// TestStageBatchesDegradationMatrix 校验 #71 降级矩阵（纯函数）：
// 挂载缺失的段与零样本段绝不进入发射候选——不伪造、不发空直方图。
func TestStageBatchesDegradationMatrix(t *testing.T) {
	full := stageDevAgg((254 << 20) | 1)
	cases := []struct {
		name  string
		s     stageSupport
		agg   DevStats
		want  []string
	}{
		{
			name: "全部挂载：三段+大小分布齐发",
			s:    stageSupport{Q2G: true, Q2D: true, D2C: true},
			agg:  full,
			want: []string{KindQ2G, KindQ2D, KindD2C, KindIOSize},
		},
		{
			name: "bio_queue 挂载失败：Q2G/Q2D 停发，仅 D2C+大小分布",
			s:    stageSupport{Q2G: false, Q2D: false, D2C: true},
			agg:  full,
			want: []string{KindD2C, KindIOSize},
		},
		{
			name: "仅 getrq 挂载失败：Q2G 停发，Q2D 只依赖 Q 仍可用",
			s:    stageSupport{Q2G: false, Q2D: true, D2C: true},
			agg:  full,
			want: []string{KindQ2D, KindD2C, KindIOSize},
		},
		{
			name: "段零样本剔除：仅 D2C 有样本（大小分布槽缺失同样剔除）",
			s:    stageSupport{Q2G: true, Q2D: true, D2C: true},
			agg:  DevStats{D2CSlots: stageSlots(2000)},
			want: []string{KindD2C},
		},
		{
			name: "全零样本：不发射任何批次",
			s:    stageSupport{Q2G: true, Q2D: true, D2C: true},
			agg:  DevStats{Q2GSlots: make([]uint64, histolog.MaxSlots), Q2DSlots: make([]uint64, histolog.MaxSlots), D2CSlots: make([]uint64, histolog.MaxSlots), SizeSlots: make([]uint64, histolog.MaxSlots)},
			want: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := stageBatches(tc.s, tc.agg)
			if len(got) != len(tc.want) {
				t.Fatalf("批次数 = %d, want %d (%+v)", len(got), len(tc.want), got)
			}
			for i, w := range tc.want {
				if got[i].kind != w {
					t.Fatalf("第 %d 个批次 kind = %s, want %s", i, got[i].kind, w)
				}
			}
		})
	}
}

// stageWindow 构造三段+大小分布全样本的窗口快照（无撞键 → base valid）。
func stageWindow(end time.Time, counters blockioBlkCounters) windowStats {
	dev := uint32((254 << 20) | 1)
	if counters.Issues == 0 {
		counters.Issues = 4
		counters.Completes = 4
	}
	return windowStats{
		WindowStart: end.Add(-15 * time.Second),
		WindowEnd:   end,
		Devs:        []devAgg{{Dev: dev, Agg: stageDevAgg(dev)}},
		DevKeys:     []uint32{dev},
		Counters:    counters,
	}
}

// TestEmitWindowStageEvents 校验三段与大小分布批次事件：kind/单位/p99 桶
// 上界、stages 标签与契约校验（stage math + 契约）。
func TestEmitWindowStageEvents(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, 100*time.Millisecond, "agent-b1")
	p.stages = stageSupport{Q2G: true, Q2D: true, D2C: true}

	end := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	if err := p.emitWindow(stageWindow(end, blockioBlkCounters{})); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}

	want := map[string]float64{
		Kind:       4096, // 总延迟 slot12 → le=4096µs（stageSlots(1000)→slot10? 见下）
		KindQ2G:    512,
		KindQ2D:    1024,
		KindD2C:    8192,
		KindIOSize: 4096,
	}
	// 总延迟样本1000µs → Log2Slot(1000)=10 → le=1024。
	want[Kind] = 1024

	seen := map[string]histRow{}
	for _, row := range fe.histogram {
		seen[row.kind] = row
	}
	if len(seen) != len(want) {
		t.Fatalf("应发射 %d 种批次，got %d: %+v", len(want), len(seen), seen)
	}
	for kind, le := range want {
		row, ok := seen[kind]
		if !ok {
			t.Fatalf("缺少 %s 批次", kind)
		}
		if err := bpfevent.ValidateHistogram(row.histJSON); err != nil {
			t.Fatalf("%s 直方图未过契约: %v", kind, err)
		}
		ev, err := bpfevent.HistogramBatchEvent(row.histJSON, kind, "2026-12-15T09:00:00Z", "ref")
		if err != nil {
			t.Fatalf("%s 批次事件构造失败: %v", kind, err)
		}
		if err := bpfevent.ValidateEventMap(ev); err != nil {
			t.Fatalf("%s 事件未过契约: %v", kind, err)
		}
		if v, _ := ev["value"].(float64); v != le {
			t.Fatalf("%s p99 桶上界 = %v, want %v", kind, v, le)
		}
		if row.labels["stages"] != "q2g,q2d,d2c" {
			t.Fatalf("%s stages 标签 = %v", kind, row.labels["stages"])
		}
		if row.labels["quality"] != features.QualityValid {
			t.Fatalf("%s 无撞键窗口 quality = %v", kind, row.labels["quality"])
		}
	}
	// 单位随 kind（io_size=bytes，其余=microseconds）。
	if ek, _ := bpfevent.KindOf(KindIOSize); ek.Unit != "bytes" {
		t.Fatalf("blockio.io_size 单位应为 bytes, got %s", ek.Unit)
	}
}

// TestEmitWindowStageDegradedOnCollision 校验撞键窗口的阶段事件同样降级
// （配对近似影响全部段），且降级事件仍过契约校验。
func TestEmitWindowStageDegradedOnCollision(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, 100*time.Millisecond, "agent-b1")
	p.stages = stageSupport{Q2G: true, Q2D: true, D2C: true}

	end := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	st := stageWindow(end, blockioBlkCounters{KeyCollisions: 2})
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	for _, row := range fe.histogram {
		if row.kind == Kind {
			continue
		}
		if row.labels["quality"] != qualityDegraded {
			t.Fatalf("%s 撞键窗口 quality = %v, want degraded", row.kind, row.labels["quality"])
		}
		reason, _ := row.labels["degraded_reason"].(string)
		if !strings.Contains(reason, "2") {
			t.Fatalf("%s degraded_reason 应含撞键次数: %q", row.kind, reason)
		}
		if err := bpfevent.ValidateHistogram(row.histJSON); err != nil {
			t.Fatalf("%s 降级直方图未过契约: %v", row.kind, err)
		}
	}
}

// TestEmitWindowStageStatsCounters 校验 blockio.stats 携带三段样本/缺失
// 计数与可用段清单；挂载降级时带 stages_unsupported（诚实可见）。
func TestEmitWindowStageStatsCounters(t *testing.T) {
	fe := &fakeEmitter{}
	p := New(fe, 15*time.Second, 100*time.Millisecond, "agent-b1")
	p.stages = stageSupport{Q2G: false, Q2D: true, D2C: true} // bio_queue 缺失

	end := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	st := stageWindow(end, blockioBlkCounters{
		StageQ2d: 3, StageD2c: 4, StageQ_missing: 1,
		StageG_missing: 2, StageOrderBad: 1, CompletesNoIssue: 1,
		SizeSamples: 4, BioqEvents: 10, BioqExpired: 1,
	})
	if err := p.emitWindow(st); err != nil {
		t.Fatalf("emitWindow: %v", err)
	}
	var stats map[string]any
	for _, r := range fe.records {
		if r["record"] == "blockio.stats" {
			stats = r
		}
	}
	if stats == nil {
		t.Fatal("缺少 blockio.stats")
	}
	for k, want := range map[string]any{
		"stages":             "q2d,d2c",
		"stage_q2g":          uint64(0),
		"stage_q2d":          uint64(3),
		"stage_d2c":          uint64(4),
		"stage_q_missing":    uint64(1),
		"stage_g_missing":    uint64(2),
		"stage_order_bad":    uint64(1),
		"completes_no_issue": uint64(1),
		"size_samples":       uint64(4),
		"bioq_events":        uint64(10),
		"bioq_expired":       uint64(1),
	} {
		if got := stats[k]; got != want {
			t.Fatalf("stats[%s] = %v, want %v", k, got, want)
		}
	}
	unsup, _ := stats["stages_unsupported"].(string)
	if !strings.Contains(unsup, "Q2G") || !strings.Contains(unsup, "block_bio_queue") {
		t.Fatalf("stages_unsupported 应说明 Q2G 与缺失挂载点: %q", unsup)
	}
	// 挂载降级下 Q2G 不发射，但 Q2D/D2C/大小分布照发。
	kinds := map[string]bool{}
	for _, row := range fe.histogram {
		kinds[row.kind] = true
	}
	if kinds[KindQ2G] {
		t.Fatal("Q2G 挂载缺失时不得发射 blockio.q2g")
	}
	for _, k := range []string{KindQ2D, KindD2C, KindIOSize} {
		if !kinds[k] {
			t.Fatalf("应发射 %s", k)
		}
	}
}

// TestStageNamesAndUnsupportedReason 校验可用段清单与降级原因文案。
func TestStageNamesAndUnsupportedReason(t *testing.T) {
	if got := (stageSupport{true, true, true}).stageNames(); got != "q2g,q2d,d2c" {
		t.Fatalf("全可用清单 = %q", got)
	}
	if got := (stageSupport{false, true, true}).stageNames(); got != "q2d,d2c" {
		t.Fatalf("Q2G 缺失清单 = %q", got)
	}
	if got := (stageSupport{false, false, true}).stageNames(); got != "d2c" {
		t.Fatalf("仅 D2C 清单 = %q", got)
	}
	if got := (stageSupport{true, true, true}).unsupportedReason(); got != "" {
		t.Fatalf("全可用不应有降级原因: %q", got)
	}
	r := (stageSupport{false, false, true}).unsupportedReason()
	if !strings.Contains(r, "Q2G") || !strings.Contains(r, "Q2D") {
		t.Fatalf("降级原因应含缺失段: %q", r)
	}
}

// TestAggregateStageSlots 校验三段/大小分布槽与阶段计数的跨 CPU 聚合。
func TestAggregateStageSlots(t *testing.T) {
	mk := func(base uint64) [32]uint64 {
		var a [32]uint64
		a[3] = base
		return a
	}
	perCPU := []blockioDevAgg{
		{Q2gSlots: mk(2), Q2dSlots: mk(3), D2cSlots: mk(4), SizeSlots: mk(5)},
		{Q2gSlots: mk(1), Q2dSlots: mk(1), D2cSlots: mk(1), SizeSlots: mk(1)},
	}
	got := aggregateDev(perCPU)
	if got.Q2GSlots[3] != 3 || got.Q2DSlots[3] != 4 || got.D2CSlots[3] != 5 || got.SizeSlots[3] != 6 {
		t.Fatalf("阶段槽聚合错误: q2g=%v q2d=%v d2c=%v size=%v",
			got.Q2GSlots[3], got.Q2DSlots[3], got.D2CSlots[3], got.SizeSlots[3])
	}
	cnt := aggregateCounters([]blockioBlkCounters{
		{StageQ2g: 1, StageQ2d: 2, StageD2c: 3, StageQ_missing: 4, StageG_missing: 5,
			StageOrderBad: 6, CompletesNoIssue: 7, SizeSamples: 8, BioqEvents: 9, BioqExpired: 10},
		{StageQ2g: 1, StageQ2d: 2, StageD2c: 3, StageQ_missing: 4, StageG_missing: 5,
			StageOrderBad: 6, CompletesNoIssue: 7, SizeSamples: 8, BioqEvents: 9, BioqExpired: 10},
	})
	if cnt.StageQ2g != 2 || cnt.StageQ2d != 4 || cnt.StageD2c != 6 ||
		cnt.StageQ_missing != 8 || cnt.StageG_missing != 10 || cnt.StageOrderBad != 12 ||
		cnt.CompletesNoIssue != 14 || cnt.SizeSamples != 16 || cnt.BioqEvents != 18 ||
		cnt.BioqExpired != 20 {
		t.Fatalf("阶段计数聚合错误: %+v", cnt)
	}
}
