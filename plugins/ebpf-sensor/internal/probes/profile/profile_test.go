package profile

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/ksym"
)

// ---- 频率归一化 ----

func TestNormalizeFreq(t *testing.T) {
	// 白名单 {19,49,99}，取最近档（档间中点并列时取低档）。
	cases := map[int]int{
		0: 19, 1: 19, 19: 19, 25: 19, 33: 19, 34: 19, 35: 49, 41: 49, 49: 49,
		60: 49, 74: 49, 75: 99, 99: 99, 100: 99, 1000: 99,
	}
	for in, want := range cases {
		if got := normalizeFreq(in); got != want {
			t.Errorf("normalizeFreq(%d) = %d, want %d", in, got, want)
		}
	}
}

// ---- 调用链折叠 ----

const kallsymsFixture = `
ffff800008000000 T _text
ffff800008100000 t ip_rcv
ffff800008200000 T tcp_v4_rcv
`

type strSource string

func (s strSource) ReadAll() ([]byte, error) { return []byte(s), nil }

func TestFoldChain(t *testing.T) {
	p := &Probe{ksyms: ksym.NewSource(strSource(kallsymsFixture))}

	// 内核帧符号化；用户态帧保持十六进制（不伪造符号）。
	got := p.foldChain([]uint64{0xffff800008100040, 0xffff800008200010, 0x7f3a40001234, 0})
	want := "ip_rcv+0x40;tcp_v4_rcv+0x10;0x7f3a40001234"
	if got != want {
		t.Fatalf("foldChain = %q, want %q", got, want)
	}
	if got := p.foldChain(nil); got != "(no stack)" {
		t.Fatalf("空链 = %q", got)
	}
	if got := p.foldChain([]uint64{0, 0}); got != "(no stack)" {
		t.Fatalf("全零帧 = %q", got)
	}
}

// ---- perf 记录解析（fixture 字节） ----

// buildSampleRecord 构造 SampleType=IP|TID|CALLCHAIN|CPU 的记录字节。
func buildSampleRecord(ip uint64, pid uint32, ips []uint64) []byte {
	buf := &bytes.Buffer{}
	bo := binary.LittleEndian
	size := 8 + 8 + 8 + len(ips)*8 + 8
	hdr := make([]byte, 8)
	bo.PutUint32(hdr[0:4], perfRecordSample)
	bo.PutUint16(hdr[4:6], 0)
	bo.PutUint16(hdr[6:8], uint16(size))
	buf.Write(hdr)

	var w64 func(v uint64)
	w64 = func(v uint64) {
		var b [8]byte
		bo.PutUint64(b[:], v)
		buf.Write(b[:])
	}
	var w32 func(v uint32)
	w32 = func(v uint32) {
		var b [4]byte
		bo.PutUint32(b[:], v)
		buf.Write(b[:])
	}
	w64(ip)
	w32(pid)
	w32(pid) // tid
	w64(uint64(len(ips)))
	for _, v := range ips {
		w64(v)
	}
	w32(0) // cpu
	w32(0) // res
	return buf.Bytes()
}

func TestParseSample(t *testing.T) {
	raw := buildSampleRecord(0xffff800008100040, 4242, []uint64{0xffff800008100040, 0xffff800008200010})
	rec, err := parseSample(raw[8:])
	if err != nil {
		t.Fatalf("parseSample: %v", err)
	}
	if rec.PID != 4242 {
		t.Fatalf("PID = %d", rec.PID)
	}
	if len(rec.IPs) != 3 || rec.IPs[0] != 0xffff800008100040 || rec.IPs[2] != 0xffff800008200010 {
		t.Fatalf("IPs = %v", rec.IPs)
	}

	// 畸形 nr：必须报错（不得越界读）。
	bad := append(append([]byte{}, raw[8:24]...), make([]byte, 8)...)
	binary.LittleEndian.PutUint64(bad[16:24], 1<<20)
	if _, err := parseSample(bad); err == nil {
		t.Fatal("畸形 nr 应报错")
	}
	if _, err := parseSample([]byte{1, 2, 3}); err == nil {
		t.Fatal("短载荷应报错")
	}
}

func TestParseLostAndHeader(t *testing.T) {
	raw := buildSampleRecord(1, 2, nil)
	hdr, err := parseHeader(raw[:8])
	if err != nil || hdr.Type != perfRecordSample {
		t.Fatalf("header = %+v %v", hdr, err)
	}
	lostPayload := make([]byte, 16)
	binary.LittleEndian.PutUint64(lostPayload[8:16], 321)
	n, err := parseLost(lostPayload)
	if err != nil || n != 321 {
		t.Fatalf("parseLost = %d %v", n, err)
	}
	if _, err := parseHeader([]byte{1}); err == nil {
		t.Fatal("短头部应报错")
	}
}

// ---- 发射截断 ----

type recEmitter struct {
	mu      sync.Mutex
	records []map[string]any
}

func (r *recEmitter) snapshot() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]map[string]any(nil), r.records...)
}

func (r *recEmitter) EmitEvent(kind string, value float64, opts bpfevent.EventOptions) error {
	return nil
}

func (r *recEmitter) EmitHistogramBatch(kind string, histogramJSON []byte, opts bpfevent.EventOptions, extra map[string]any) error {
	return nil
}

func (r *recEmitter) EmitEventArtifactBatch(kind string, value float64, opts bpfevent.EventOptions, artifactName string, artifact map[string]any) error {
	return nil
}

func (r *recEmitter) EmitSensorRecord(name string, fields map[string]any) error {
	rec := map[string]any{"record": name}
	for k, v := range fields {
		rec[k] = v
	}
	r.mu.Lock()
	r.records = append(r.records, rec)
	r.mu.Unlock()
	return nil
}

func TestEmitArtifactTruncation(t *testing.T) {
	em := &recEmitter{}
	p := New(em, 0, 99, time.Second, -1, "node-1")
	p.ksyms = ksym.NewSource(strSource(kallsymsFixture))

	// 超出 foldedMaxLines 的不同栈：截断计数如实。
	folded := make(map[string]uint64)
	for i := 0; i < foldedMaxLines+1000; i++ {
		folded[p.foldChain([]uint64{0xffff800008100000 + uint64(i)})] = 1
	}
	sink := &fakeSink{lost: 7, cpus: 4}
	p.emit(sink, folded)

	recs := em.snapshot()
	if len(recs) != 1 {
		t.Fatalf("应发 1 条 profile.artifact: %d", len(recs))
	}
	rec := recs[0]
	if rec["truncated_lines"].(int) != 1000 {
		t.Fatalf("truncated_lines = %v, want 1000", rec["truncated_lines"])
	}
	if rec["lost"].(uint64) != 7 || rec["cpus"].(int) != 4 {
		t.Fatalf("lost/cpus 错误: %v %v", rec["lost"], rec["cpus"])
	}
	if rec["symbolization"] != "kernel=kallsyms, user=raw-address" {
		t.Fatalf("symbolization 标注缺失: %v", rec["symbolization"])
	}
	if n := strings.Count(rec["folded"].(string), "\n"); n != foldedMaxLines {
		t.Fatalf("folded 行数 = %d, want %d", n, foldedMaxLines)
	}
}

// ---- 采样器桩 + 时限自动卸载 ----

type fakeSink struct {
	samples chan Sample
	lost    uint64
	cpus    int
	closed  atomic.Bool
}

func (f *fakeSink) Samples() <-chan Sample { return f.samples }
func (f *fakeSink) LostTotal() uint64      { return f.lost }
func (f *fakeSink) CPUs() int              { return f.cpus }
func (f *fakeSink) Close() error {
	f.closed.Store(true)
	return nil
}

func TestStartAutoUnload(t *testing.T) {
	em := &recEmitter{}
	p := New(em, 0, 19, 300*time.Millisecond, -1, "node-1")
	p.ksyms = ksym.NewSource(strSource(kallsymsFixture))

	origSampler := newSystemSampler
	defer func() { newSystemSampler = origSampler }()
	sink := &fakeSink{samples: make(chan Sample, 16), cpus: 2}
	newSystemSampler = func(freq, pid int) (StackSink, error) { return sink, nil }

	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	sink.samples <- Sample{PID: 1, IPs: []uint64{0xffff800008100010}}

	deadline := time.Now().Add(3 * time.Second)
	var recs []map[string]any
	for {
		recs = em.snapshot()
		if len(recs) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("时限到期后未自动收尾发射")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !sink.closed.Load() {
		t.Fatal("时限到期后采样器应已关闭（fd 卸载）")
	}
	if recs[0]["freq_hz"].(int) != 19 {
		t.Fatalf("freq_hz = %v", recs[0]["freq_hz"])
	}
}

type samplerErr struct{}

func (samplerErr) Error() string { return "not linux" }

func TestStartSamplerFailure(t *testing.T) {
	em := &recEmitter{}
	p := New(em, 0, 99, time.Second, -1, "node-1")
	origSampler := newSystemSampler
	defer func() { newSystemSampler = origSampler }()
	newSystemSampler = func(freq, pid int) (StackSink, error) {
		return nil, samplerErr{}
	}
	err := p.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "perf_event sampler unavailable") {
		t.Fatalf("采样器不可用应返回结构化错误: %v", err)
	}
	// 失败后 Close 幂等无害。
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
