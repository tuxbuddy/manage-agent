package profile

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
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
	// 空页小值（坏回溯把 cpu/res 等字段读成帧）与地址洞内的值丢弃，
	// 不把垃圾当热点帧渲染；无法证伪的用户态值如实保留为十六进制。
	if got := p.foldChain([]uint64{0x4, 0x5, 0xffff800008100040}); got != "ip_rcv+0x40" {
		t.Fatalf("空页垃圾帧应被丢弃 = %q", got)
	}
	// 内核态地址与最近符号偏移荒谬（坏回溯产物）→ 丢弃。
	if got := p.foldChain([]uint64{0xffff800028000000}); got != "(no stack)" {
		t.Fatalf("荒谬偏移的内核帧应被丢弃 = %q", got)
	}
	for _, tc := range []struct {
		ip   uint64
		want bool
	}{
		{0x0000aaaaab9aa734, true},  // 用户态（PIE）
		{0x0000ffffa33d8d7c, true},  // 用户态高位（栈附近，<2^48）
		{0xffff8000814d0e20, true},  // 内核态
		{0x00007fffffffffff, true},  // 用户态上界
		{0x0000800000000000, true},  // arm64 用户态合法（2^47 处）
		{0x0001000000000000, false}, // 地址洞下沿（≥2^48 且非内核）
		{0xffff7fffffffffff, false}, // 地址洞上沿
	} {
		if got := canonicalAddr(tc.ip); got != tc.want {
			t.Errorf("canonicalAddr(%#x) = %v, want %v", tc.ip, got, tc.want)
		}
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

func TestSymbolOffsetSane(t *testing.T) {
	cases := map[string]bool{
		"ip_rcv":                true,  // offset 0
		"ip_rcv+0x40":           true,  // KB 级
		"ip_rcv+0x1000000":      true,  // 16MiB
		"ip_rcv+0x7fff7cad25f8": false, // 9PB：坏回溯
		"ip_rcv+0xzz":           true,  // 解析失败不误杀
	}
	for in, want := range cases {
		if got := symbolOffsetSane(in); got != want {
			t.Errorf("symbolOffsetSane(%q) = %v, want %v", in, got, want)
		}
	}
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

type recEvent struct {
	Kind  string
	Value float64
	Opts  bpfevent.EventOptions
}

type recEmitter struct {
	mu      sync.Mutex
	records []map[string]any
	events  []recEvent
}

func (r *recEmitter) snapshot() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]map[string]any(nil), r.records...)
}

func (r *recEmitter) eventsSnapshot() []recEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recEvent(nil), r.events...)
}

func (r *recEmitter) EmitEvent(kind string, value float64, opts bpfevent.EventOptions) error {
	r.mu.Lock()
	r.events = append(r.events, recEvent{Kind: kind, Value: value, Opts: opts})
	r.mu.Unlock()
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
	p := New(em, 0, 99, time.Second, -1, "", "node-1")
	p.ksyms = ksym.NewSource(strSource(kallsymsFixture))

	// 超出 foldedMaxLines 的不同栈：截断计数如实。
	folded := make(map[string]uint64)
	for i := 0; i < foldedMaxLines+1000; i++ {
		folded[p.foldChain([]uint64{0xffff800008100000 + uint64(i)})] = 1
	}
	sink := &fakeSink{lost: 7, cpus: 4}
	p.emit(sink, folded, time.Now(), time.Second)

	recs := em.snapshot()
	if len(recs) != 2 {
		t.Fatalf("应发 profile.artifact + profile.pprof 两条: %d", len(recs))
	}
	if recs[1]["record"] != "profile.pprof" {
		t.Fatalf("第二条应为 profile.pprof: %v", recs[1]["record"])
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
	p := New(em, 0, 19, 300*time.Millisecond, -1, "", "node-1")
	p.ksyms = ksym.NewSource(strSource(kallsymsFixture))

	origSampler := newSystemSampler
	defer func() { newSystemSampler = origSampler }()
	sink := &fakeSink{samples: make(chan Sample, 16), cpus: 2}
	newSystemSampler = func(freq, pid int, cgroup string) (StackSink, error) { return sink, nil }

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
	p := New(em, 0, 99, time.Second, -1, "", "node-1")
	origSampler := newSystemSampler
	defer func() { newSystemSampler = origSampler }()
	newSystemSampler = func(freq, pid int, cgroup string) (StackSink, error) {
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

// ---- cgroup 路径解析 ----

func TestResolveCgroupDir(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "slice")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	// 已存在目录：原样返回。
	got, err := resolveCgroupDir(sub)
	if err != nil || got != sub {
		t.Fatalf("目录 = %q, %v", got, err)
	}
	// 误传控制文件：取所在目录。
	f := filepath.Join(sub, "cgroup")
	if err := os.WriteFile(f, []byte("0::/slice\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err = resolveCgroupDir(f)
	if err != nil || got != sub {
		t.Fatalf("控制文件 → %q, %v", got, err)
	}
	// 相对路径：按 /sys/fs/cgroup 解析（不存在时报结构化 unsupported）。
	_, err = resolveCgroupDir("no/such/cgroup")
	if err == nil || !strings.Contains(err.Error(), "cgroup filter unsupported") {
		t.Fatalf("相对路径缺失应报 unsupported: %v", err)
	}
	// 空串 / 不存在的绝对路径。
	if _, err = resolveCgroupDir("  "); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("空路径应报错: %v", err)
	}
	if _, err = resolveCgroupDir(filepath.Join(dir, "missing")); err == nil ||
		!strings.Contains(err.Error(), "cgroup filter unsupported") {
		t.Fatalf("缺失路径应报 unsupported: %v", err)
	}
	// 非目录文件（且不叫 cgroup）：拒绝。
	pf := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(pf, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err = resolveCgroupDir(pf); err == nil || !strings.Contains(err.Error(), "not a cgroup directory") {
		t.Fatalf("非目录应拒绝: %v", err)
	}
}

// ---- pid/cgroup 互斥 ----

func TestStartPidCgroupExclusive(t *testing.T) {
	em := &recEmitter{}
	p := New(em, 0, 99, time.Second, 42, "/sys/fs/cgroup/foo", "node-1")
	err := p.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "互斥") {
		t.Fatalf("pid+cgroup 组合应被拒绝: %v", err)
	}
	// 采样器未被调用（拒绝发生在采样前）。
	orig := newSystemSampler
	defer func() { newSystemSampler = orig }()
	newSystemSampler = func(freq, pid int, cgroup string) (StackSink, error) {
		t.Fatal("互斥拒绝后不应创建采样器")
		return nil, nil
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// ---- profile.pprof 制品发射形态 ----

func TestEmitPprofRecord(t *testing.T) {
	em := &recEmitter{}
	p := New(em, 0, 99, time.Second, -1, "", "node-1")
	p.ksyms = ksym.NewSource(strSource(kallsymsFixture))

	folded := map[string]uint64{
		"ip_rcv+0x40;tcp_v4_rcv+0x10": 5,
		"do_idle":                     2,
	}
	sink := &fakeSink{lost: 3, cpus: 2}
	begin := time.Unix(1765600000, 0)
	p.emit(sink, folded, begin, 42*time.Millisecond)

	recs := em.snapshot()
	if len(recs) != 2 {
		t.Fatalf("应发 profile.artifact + profile.pprof: %d", len(recs))
	}
	pprof := recs[1]
	if pprof["record"] != "profile.pprof" {
		t.Fatalf("第二条记录 = %v", pprof["record"])
	}
	// 验收 3 口径：artifact_ref / 制品字节数 / 实际时长 / 丢失。
	for _, f := range []string{"artifact_ref", "bytes", "actual_duration_s", "samples", "lost"} {
		if _, ok := pprof[f]; !ok {
			t.Fatalf("profile.pprof 缺字段 %q: %v", f, pprof)
		}
	}
	if pprof["bytes"].(int) == 0 {
		t.Fatal("bytes 应为压缩后制品大小（>0）")
	}
	if pprof["actual_duration_s"].(float64) != 0.042 {
		t.Fatalf("actual_duration_s = %v", pprof["actual_duration_s"])
	}
	if pprof["samples"].(uint64) != 7 {
		t.Fatalf("samples = %v, want 7", pprof["samples"])
	}
	if pprof["artifact_ref"] == recs[0]["artifact_ref"] {
		t.Fatal("两条制品的 artifact_ref 应互不相同")
	}

	// pprof 载荷：base64 → gzip → 结构可解（字段号 1/2/6 均出现）。
	raw, err := base64.StdEncoding.DecodeString(pprof["pprof"].(string))
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	if raw[0] != 0x1f || raw[1] != 0x8b {
		t.Fatalf("pprof 制品应为 gzip: %x", raw[:2])
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("gzip: %v", err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	fields, err := decodePprof(plain)
	if err != nil {
		t.Fatalf("decode pprof: %v", err)
	}
	seen := map[int]bool{}
	for _, f := range fields {
		seen[f.field] = true
	}
	for _, want := range []int{pprofFieldSampleType, pprofFieldSample, pprofFieldLocation, pprofFieldFunction, pprofFieldStringTable} {
		if !seen[want] {
			t.Fatalf("pprof 缺字段 %d: %v", want, seen)
		}
	}

	// folded 制品同样带实际时长/字节数。
	art := recs[0]
	if art["actual_duration_s"].(float64) != 0.042 || art["bytes"].(int) == 0 {
		t.Fatalf("profile.artifact 实际时长/字节数错误: %v", art)
	}
}

// ---- #62 Build ID 制品字段 ----

// TestEmitBuildIDFields profile.artifact / profile.pprof 都要上报
// build_ids 索引与 build_id_quality 标注（缺失显式 unsupported + 原因）。
func TestEmitBuildIDFields(t *testing.T) {
	const path = "/usr/bin/demo"
	buildID := fixtureBuildIDHex

	// 有 Build ID：valid + 索引。
	em := &recEmitter{}
	p := New(em, 0, 99, time.Second, -1, "", "node-1")
	p.ksyms = ksym.NewSource(strSource(kallsymsFixture))
	p.usersyms = &userSymTable{
		maps:     []userMapping{{start: 0x400000, end: 0x500000, path: path}},
		files:    map[string][]userSymbol{path: {{fileOff: 0x10, size: 0x20, name: "main"}}},
		buildIDs: map[string]string{path: buildID},
	}
	p.emit(&fakeSink{cpus: 2}, map[string]uint64{"main": 1}, time.Now(), time.Second)

	recs := em.snapshot()
	if len(recs) != 2 {
		t.Fatalf("应发 profile.artifact + profile.pprof: %d", len(recs))
	}
	art := recs[0]
	if art["build_id_quality"] != features.QualityValid {
		t.Fatalf("artifact build_id_quality = %v, want valid", art["build_id_quality"])
	}
	if reason, _ := art["build_id_reason"].(string); reason != "" {
		t.Fatalf("valid 时 build_id_reason 应为空: %q", reason)
	}
	ids, ok := art["build_ids"].([]map[string]any)
	if !ok || len(ids) != 1 || ids[0]["path"] != path || ids[0]["build_id"] != buildID {
		t.Fatalf("artifact build_ids = %v", art["build_ids"])
	}

	// pprof 记录同样带索引与标注。
	pp := recs[1]
	if pp["record"] != "profile.pprof" {
		t.Fatalf("第二条 = %v", pp["record"])
	}
	if pp["build_id_quality"] != features.QualityValid {
		t.Fatalf("pprof build_id_quality = %v", pp["build_id_quality"])
	}
	if ids, ok := pp["build_ids"].([]map[string]any); !ok || len(ids) != 1 || ids[0]["build_id"] != buildID {
		t.Fatalf("pprof build_ids = %v", pp["build_ids"])
	}
	// pprof protobuf 的 string_table 里带上 build_ids（制品自身可关联符号源）。
	raw, err := base64.StdEncoding.DecodeString(pp["pprof"].(string))
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("gzip: %v", err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	fields, err := decodePprof(plain)
	if err != nil {
		t.Fatalf("decode pprof: %v", err)
	}
	var found bool
	for _, f := range fields {
		if f.field == pprofFieldStringTable && strings.Contains(string(f.bytes), "build_ids: "+path+"="+buildID) {
			found = true
		}
	}
	if !found {
		t.Fatal("pprof string_table 应含 build_ids 注释")
	}

	// 无 Build ID（表都建不起来，如全机采样）：显式 unsupported + 原因。
	em2 := &recEmitter{}
	p2 := New(em2, 0, 99, time.Second, -1, "", "node-1")
	p2.ksyms = ksym.NewSource(strSource(kallsymsFixture))
	p2.emit(&fakeSink{cpus: 1}, map[string]uint64{"main": 1}, time.Now(), time.Second)
	art2 := em2.snapshot()[0]
	if art2["build_id_quality"] != features.QualityUnsupported {
		t.Fatalf("缺 Build ID 时 build_id_quality = %v, want unsupported", art2["build_id_quality"])
	}
	if reason, _ := art2["build_id_reason"].(string); reason == "" {
		t.Fatal("缺 Build ID 必须给出原因（不静默失败）")
	}
	if ids, ok := art2["build_ids"].([]map[string]any); !ok || len(ids) != 0 {
		t.Fatalf("缺 Build ID 时 build_ids 应为空: %v", art2["build_ids"])
	}
}
