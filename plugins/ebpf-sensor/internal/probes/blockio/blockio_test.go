package blockio

import (
	"bytes"
	"encoding/binary"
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
	copy(raw[25:41], evt.Comm)
	return raw
}

// TestDecodeSlowIOLayout 校验慢 IO 事件解码与 golden 形态（与 C 结构逐字段对应）。
func TestDecodeSlowIOLayout(t *testing.T) {
	evt := SlowIOEvent{
		TsNS: 12345, Dev: (254 << 20) | 1, Bytes: 4096, DeltaUS: 250000,
		Tgid: 4321, Dir: 1, Comm: "fio",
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
	copy(raw[25:41], []byte("fio\x00rest"))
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
		{Slots: slots(map[int]uint64{3: 4}), RdIos: 2, RdBytes: 8192},
		{Slots: slots(map[int]uint64{3: 1, 20: 1}), WrIos: 3, WrBytes: 12288},
	}
	got := aggregateDev(perCPU)
	if got.Slots[3] != 5 || got.Slots[20] != 1 {
		t.Fatalf("slot 聚合错误: %v", got.Slots)
	}
	if got.RdIos != 2 || got.RdBytes != 8192 || got.WrIos != 3 || got.WrBytes != 12288 {
		t.Fatalf("吞吐聚合错误: %+v", got)
	}
}

// TestAggregateCounters 校验计数器聚合。
func TestAggregateCounters(t *testing.T) {
	got := aggregateCounters([]blockioBlkCounters{
		{Issues: 10, Completes: 8, CompletesNoStart: 1, RqFull: 2, SlowEmitted: 3, SlowDropped: 4, Errors: 1},
		{Issues: 5, Completes: 6, CompletesNoStart: 0, RqFull: 0, SlowEmitted: 1, SlowDropped: 2, Errors: 0},
	})
	if got.Issues != 15 || got.Completes != 14 || got.CompletesNoStart != 1 ||
		got.RqFull != 2 || got.SlowEmitted != 4 || got.SlowDropped != 6 || got.Errors != 1 {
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
