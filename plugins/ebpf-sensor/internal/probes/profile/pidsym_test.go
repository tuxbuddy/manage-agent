package profile

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/ksym"
)

// buildSampleRecordPIDTID 构造 PERF_SAMPLE_IP|TID|CALLCHAIN|CPU 记录字节
// （pid 与 tid 可不同，验证按 PERF_SAMPLE_PID/TID 解析）。
func buildSampleRecordPIDTID(ip uint64, pid, tid uint32, ips []uint64) []byte {
	buf := make([]byte, 0, 8+8+8+len(ips)*8+8)
	le := binary.LittleEndian
	hdr := make([]byte, 8)
	le.PutUint32(hdr[0:4], perfRecordSample)
	le.PutUint16(hdr[6:8], uint16(8+8+8+len(ips)*8+8))
	buf = append(buf, hdr...)
	var b8 [8]byte
	var b4 [4]byte
	le.PutUint64(b8[:], ip)
	buf = append(buf, b8[:]...)
	le.PutUint32(b4[:], pid)
	buf = append(buf, b4[:]...)
	le.PutUint32(b4[:], tid)
	buf = append(buf, b4[:]...)
	le.PutUint64(b8[:], uint64(len(ips)))
	buf = append(buf, b8[:]...)
	for _, v := range ips {
		le.PutUint64(b8[:], v)
		buf = append(buf, b8[:]...)
	}
	le.PutUint32(b4[:], 0) // cpu
	buf = append(buf, b4[:]...)
	le.PutUint32(b4[:], 0) // res
	buf = append(buf, b4[:]...)
	return buf
}

func TestParseSamplePIDAndTID(t *testing.T) {
	raw := buildSampleRecordPIDTID(0xffff800008100040, 100, 200, []uint64{0xffff800008200010})
	rec, err := parseSample(raw[8:])
	if err != nil {
		t.Fatalf("parseSample: %v", err)
	}
	if rec.PID != 100 || rec.TID != 200 {
		t.Fatalf("PID/TID = %d/%d, want 100/200", rec.PID, rec.TID)
	}
	if len(rec.IPs) != 2 || rec.IPs[0] != 0xffff800008100040 || rec.IPs[1] != 0xffff800008200010 {
		t.Fatalf("IPs = %v", rec.IPs)
	}
}

// mapsLineFor 生成指向 path 的可执行映射行（文件偏移 0x200 = fixture .text 起点）。
func mapsLineFor(start uint64, path string) string {
	return fmt.Sprintf("%x-%x r-xp 00000200 00:00 0 %s\n", start, start+0x1000, path)
}

// TestPIDSymCacheResolvesPerPID 全机采样按 PID 分组：同一二进制在不同进程
// 的不同 ASLR 基址都能正确解析；PID 之间映射互不串用（各自只认自己的 maps）。
func TestPIDSymCacheResolvesPerPID(t *testing.T) {
	path := writeELFFixture(t)
	const startA, startB = uint64(0x100000), uint64(0x200000)
	orig := readProcMaps
	t.Cleanup(func() { readProcMaps = orig })
	readProcMaps = func(pid int) ([]byte, error) {
		switch pid {
		case 100:
			return []byte(mapsLineFor(startA, path)), nil
		case 200:
			return []byte(mapsLineFor(startB, path)), nil
		default:
			return nil, fmt.Errorf("no such process %d", pid)
		}
	}
	p := &Probe{ksyms: ksym.NewSource(strSource(kallsymsFixture)), debuginfo: debuginfoOptions{}}
	p.pidSyms = newPIDSymCache(8, p.debuginfo)

	// pid 100：用户态帧 foo（PIE/ASLR 基址 A）+ 内核帧。
	if got := p.foldChainForPID(100, []uint64{startA + 0x10, 0xffff800008100040}); got != "foo;ip_rcv+0x40" {
		t.Fatalf("pid 100 fold = %q", got)
	}
	// pid 200：同一符号在基址 B 下仍解析正确。
	if got := p.foldChainForPID(200, []uint64{startB + 0x14}); got != "foo+0x4" {
		t.Fatalf("pid 200 fold = %q", got)
	}
	// pid 100 看不到 pid 200 的映射：回退原始十六进制（不伪造符号）。
	if got := p.foldChainForPID(100, []uint64{startB + 0x10}); got != fmt.Sprintf("0x%x", startB+0x10) {
		t.Fatalf("跨 PID 地址不应解析: %q", got)
	}
	stats := p.pidSyms.stats()
	if stats["entries"].(int) != 2 || stats["misses"].(uint64) != 2 || stats["hits"].(uint64) != 1 {
		t.Fatalf("cache stats = %v", stats)
	}
	if stats["resolved_user_frames"].(uint64) != 2 || stats["raw_user_frames"].(uint64) != 1 {
		t.Fatalf("frame stats = %v", stats)
	}
	// PID 0（内核线程/空闲任务）不占缓存、不计未命中。
	if got := p.foldChainForPID(0, []uint64{0xffff800008100040}); got != "ip_rcv+0x40" {
		t.Fatalf("pid 0 fold = %q", got)
	}
	if st := p.pidSyms.stats(); st["misses"].(uint64) != 2 || st["entries"].(int) != 2 {
		t.Fatalf("pid 0 不应污染缓存统计: %v", st)
	}
	// 有 raw 回退帧 → symbolization 如实附 +raw-address。
	if got := p.pidSyms.symbolizationLabel(); got != "kernel=kallsyms, user=per-pid-elf-symtab+raw-address" {
		t.Fatalf("label = %q", got)
	}
}

// TestPIDSymCacheLRUBounded 缓存按 LRU 有界（上限严格生效），失败结果负缓存
// 不反复 IO，超限淘汰最久未用进程。
func TestPIDSymCacheLRUBounded(t *testing.T) {
	loads := map[int]int{}
	loader := func(pid int, _ debuginfoOptions) (*userSymTable, error) {
		loads[pid]++
		if pid == 3 {
			return nil, fmt.Errorf("permission denied")
		}
		return &userSymTable{
			maps:  []userMapping{{start: 0x1000, end: 0x2000, path: fmt.Sprintf("/proc/%d/exe", pid)}},
			files: map[string][]userSymbol{fmt.Sprintf("/proc/%d/exe", pid): {{fileOff: 0, size: 0x100, name: fmt.Sprintf("fn%d", pid)}}},
		}, nil
	}
	c := newPIDSymCacheWith(2, debuginfoOptions{}, loader)
	if c.get(1) == nil || c.get(2) == nil {
		t.Fatal("前两个进程应加载成功")
	}
	if c.get(1) == nil || loads[1] != 1 {
		t.Fatalf("pid1 二次访问应命中缓存: loads=%v", loads)
	}
	if c.get(3) != nil {
		t.Fatal("pid3 加载失败应返回 nil")
	}
	if len(c.entries) != 2 || c.evictions != 1 {
		t.Fatalf("LRU 上界失效: entries=%d evictions=%d", len(c.entries), c.evictions)
	}
	// pid2 是最久未用，应已被淘汰；再次访问触发重新加载。
	if _, ok := c.entries[2]; ok {
		t.Fatal("pid2 应已被 LRU 淘汰")
	}
	if c.get(3) != nil || loads[3] != 1 {
		t.Fatalf("失败结果应负缓存，不重复加载: loads=%v", loads)
	}
	if c.get(2) == nil || loads[2] != 2 {
		t.Fatalf("pid2 淘汰后应重新加载: loads=%v", loads)
	}
	if len(c.entries) > 2 {
		t.Fatalf("entries=%d 超上界", len(c.entries))
	}
	st := c.stats()
	if st["load_errors"].(uint64) != 1 || st["last_error"] == "" {
		t.Fatalf("失败统计缺失: %v", st)
	}
	if st["evictions"].(uint64) != 2 {
		t.Fatalf("evictions = %v", st)
	}
}

// TestPIDSymCacheRawFallbackOnUnreadableAndStripped 被删/无权限/strip 进程
// 回退 raw-address 并如实标注 symbolization，绝不伪造符号。
func TestPIDSymCacheRawFallbackOnUnreadableAndStripped(t *testing.T) {
	symbolPath := writeELFFixture(t)
	stripPath := writeELFFixtureOpts(t, elfFixture{buildID: fixtureBuildID(), strip: true})
	const startSym, startStrip = uint64(0x300000), uint64(0x400000)
	orig := readProcMaps
	t.Cleanup(func() { readProcMaps = orig })
	readProcMaps = func(pid int) ([]byte, error) {
		switch pid {
		case 10: // 权限不足/进程已删
			return nil, fmt.Errorf("permission denied")
		case 20: // strip 二进制（无 symtab，只有 Build ID）
			return []byte(mapsLineFor(startStrip, stripPath)), nil
		case 30:
			return []byte(mapsLineFor(startSym, symbolPath)), nil
		default:
			return nil, fmt.Errorf("no such process")
		}
	}
	p := &Probe{ksyms: ksym.NewSource(strSource(kallsymsFixture)), debuginfo: debuginfoOptions{}}
	p.pidSyms = newPIDSymCache(8, p.debuginfo)

	raw10 := fmt.Sprintf("0x%x", startSym+0x10)
	if got := p.foldChainForPID(10, []uint64{startSym + 0x10}); got != raw10 {
		t.Fatalf("不可读进程应回退 raw: %q", got)
	}
	raw20 := fmt.Sprintf("0x%x", startStrip+0x10)
	if got := p.foldChainForPID(20, []uint64{startStrip + 0x10}); got != raw20 {
		t.Fatalf("strip 进程应回退 raw: %q", got)
	}
	if got := p.pidSyms.symbolizationLabel(); got != "kernel=kallsyms, user=raw-address" {
		t.Fatalf("全 raw 时 label = %q", got)
	}
	st := p.pidSyms.stats()
	if st["failed_pids"].(int) != 1 || st["raw_fallback_pids"].(int) != 1 {
		t.Fatalf("失败/回退统计 = %v", st)
	}
	// 加入一个可符号化进程 → 混合态必须如实标 +raw-address。
	if got := p.foldChainForPID(30, []uint64{startSym + 0x10}); got != "foo" {
		t.Fatalf("可符号化进程应解析为 foo: %q", got)
	}
	if got := p.pidSyms.symbolizationLabel(); got != "kernel=kallsyms, user=per-pid-elf-symtab+raw-address" {
		t.Fatalf("混合 label = %q", got)
	}
	st = p.pidSyms.stats()
	if st["symbolized_pids"].(int) != 1 || st["failed_pids"].(int) != 1 || st["raw_fallback_pids"].(int) != 1 {
		t.Fatalf("混合统计 = %v", st)
	}
}

func TestPIDSymCacheSymbolizationLabelVariants(t *testing.T) {
	if got := (*pidSymCache)(nil).symbolizationLabel(); got != "kernel=kallsyms, user=raw-address" {
		t.Fatalf("nil cache label = %q", got)
	}
	empty := newPIDSymCacheWith(4, debuginfoOptions{}, func(int, debuginfoOptions) (*userSymTable, error) {
		return nil, fmt.Errorf("x")
	})
	if got := empty.symbolizationLabel(); got != "kernel=kallsyms, user=raw-address" {
		t.Fatalf("empty cache label = %q", got)
	}
	symOnly := newPIDSymCacheWith(4, debuginfoOptions{}, func(int, debuginfoOptions) (*userSymTable, error) {
		return demoTable(), nil
	})
	if tbl := symOnly.get(1); tbl == nil {
		t.Fatal("应加载成功")
	}
	if got := symOnly.symbolizationLabel(); got != "kernel=kallsyms, user=per-pid-elf-symtab" {
		t.Fatalf("symOnly label = %q", got)
	}
	diOnly := newPIDSymCacheWith(4, debuginfoOptions{}, func(int, debuginfoOptions) (*userSymTable, error) {
		return &userSymTable{
			maps:             []userMapping{{start: 0x1000, end: 0x2000, path: "/x"}},
			files:            map[string][]userSymbol{"/x": {{fileOff: 0, size: 0x10, name: "f"}}},
			buildIDs:         map[string]string{"/x": fixtureBuildIDHex},
			debuginfoSources: map[string]string{"/x": "local:/usr/lib/debug"},
		}, nil
	})
	if diOnly.get(1) == nil {
		t.Fatal("应加载成功")
	}
	if got := diOnly.symbolizationLabel(); got != "kernel=kallsyms, user=per-pid-debuginfo" {
		t.Fatalf("diOnly label = %q", got)
	}
	both := newPIDSymCacheWith(4, debuginfoOptions{}, func(int, debuginfoOptions) (*userSymTable, error) {
		return &userSymTable{
			maps: []userMapping{
				{start: 0x1000, end: 0x2000, path: "/a"},
				{start: 0x3000, end: 0x4000, path: "/b"},
			},
			files: map[string][]userSymbol{
				"/a": {{fileOff: 0, size: 0x10, name: "fa"}},
				"/b": {{fileOff: 0, size: 0x10, name: "fb"}},
			},
			buildIDs:         map[string]string{"/b": fixtureBuildIDHex},
			debuginfoSources: map[string]string{"/b": "local:/usr/lib/debug"},
		}, nil
	})
	if both.get(1) == nil {
		t.Fatal("应加载成功")
	}
	if got := both.symbolizationLabel(); got != "kernel=kallsyms, user=per-pid-elf-symtab+debuginfo" {
		t.Fatalf("both label = %q", got)
	}
}

// TestEmitProfileKindEventAndPerPIDFields 全机模式 emit：profile.oncpu 契约
// 事件（unit=count，artifact_ref 指向 folded 制品）+ per-pid 符号化统计标注。
func TestEmitProfileKindEventAndPerPIDFields(t *testing.T) {
	em := &recEmitter{}
	p := New(em, 0, 99, time.Second, -1, "", "node-1")
	p.ksyms = ksym.NewSource(strSource(kallsymsFixture))
	p.pidSyms = newPIDSymCacheWith(4, debuginfoOptions{}, func(int, debuginfoOptions) (*userSymTable, error) {
		return demoTable(), nil
	})
	folded := map[string]uint64{
		p.foldChainForPID(4242, []uint64{0x401010, 0xffff800008100040}): 5,
	}
	if len(folded) != 1 {
		t.Fatalf("folded = %v", folded)
	}
	sink := &fakeSink{lost: 1, cpus: 2}
	p.emit(sink, folded, time.Unix(1765600000, 0), 100*time.Millisecond)

	recs := em.snapshot()
	if len(recs) != 2 || recs[0]["record"] != "profile.artifact" || recs[1]["record"] != "profile.pprof" {
		t.Fatalf("records = %v", recs)
	}
	art := recs[0]
	label, _ := art["symbolization"].(string)
	if !strings.Contains(label, "per-pid-elf-symtab") {
		t.Fatalf("symbolization = %q", label)
	}
	for _, rec := range recs {
		if rec["user_symbolization_quality"] != features.QualityValid {
			t.Fatalf("user_symbolization_quality = %v", rec["user_symbolization_quality"])
		}
		stats, ok := rec["user_symbolization"].(map[string]any)
		if !ok || stats["entries"].(int) != 1 {
			t.Fatalf("user_symbolization stats = %v", rec["user_symbolization"])
		}
	}
	events := em.eventsSnapshot()
	if len(events) != 1 {
		t.Fatalf("应发 1 条 profile.oncpu 契约事件: %v", events)
	}
	ev := events[0]
	if Kind != "profile.oncpu" || ev.Kind != Kind || ev.Value != 5 {
		t.Fatalf("event = %+v", ev)
	}
	if ev.Opts.ArtifactRef != art["artifact_ref"] {
		t.Fatalf("event artifact_ref = %q, artifact = %v", ev.Opts.ArtifactRef, art["artifact_ref"])
	}
	if ev.Opts.Labels["probe"] != Name || ev.Opts.Labels["symbolization"] != label {
		t.Fatalf("event labels = %v", ev.Opts.Labels)
	}
	// 事件必须真正通过 bpf-event/v1 共享契约（kind 表 + 校验器）。
	if _, ok := bpfevent.KindOf(Kind); !ok {
		t.Fatalf("kind %q 未进 bpfevent.EventKinds 共享表", Kind)
	}
	if _, err := bpfevent.NewEventNow(Kind, ev.Value, bpfevent.EventOptions{
		ArtifactRef: ev.Opts.ArtifactRef, Labels: ev.Opts.Labels,
	}); err != nil {
		t.Fatalf("profile.oncpu 事件未通过契约校验: %v", err)
	}
}

// TestStartWholeMachinePerPIDSymbolization 端到端：全机模式 Start 建 PID 缓存，
// collect 按样本 PID 符号化并发射 profile.oncpu + profile.artifact。
func TestStartWholeMachinePerPIDSymbolization(t *testing.T) {
	path := writeELFFixture(t)
	const mapStart = uint64(0x500000)
	origMaps := readProcMaps
	t.Cleanup(func() { readProcMaps = origMaps })
	readProcMaps = func(pid int) ([]byte, error) {
		if pid == 4242 {
			return []byte(mapsLineFor(mapStart, path)), nil
		}
		return nil, fmt.Errorf("no such process %d", pid)
	}

	em := &recEmitter{}
	p := New(em, 0, 19, 300*time.Millisecond, -1, "", "node-1")
	p.ksyms = ksym.NewSource(strSource(kallsymsFixture))
	origSampler := newSystemSampler
	defer func() { newSystemSampler = origSampler }()
	sink := &fakeSink{samples: make(chan Sample, 16), cpus: 2}
	newSystemSampler = func(freq, pid int, cgroup string) (StackSink, error) { return sink, nil }

	if err := p.Start(t.Context()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if p.pidSyms == nil {
		t.Fatal("全机模式 Start 应建立按 PID 符号化缓存")
	}
	sink.samples <- Sample{PID: 4242, TID: 4243, IPs: []uint64{mapStart + 0x10, 0xffff800008100040}}
	sink.samples <- Sample{PID: 9999, TID: 9999, IPs: []uint64{mapStart + 0x10}} // 不存在的进程 → raw

	deadline := time.Now().Add(3 * time.Second)
	var recs []map[string]any
	for time.Now().Before(deadline) {
		recs = em.snapshot()
		if len(recs) >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(recs) < 2 {
		t.Fatalf("未等到 profile.artifact/profile.pprof: %v", recs)
	}
	art := recs[0]
	folded, _ := art["folded"].(string)
	if !strings.Contains(folded, "foo;ip_rcv+0x40") {
		t.Fatalf("用户态帧未按 PID 符号化: %q", folded)
	}
	if !strings.Contains(folded, fmt.Sprintf("0x%x", mapStart+0x10)) {
		t.Fatalf("不存在进程应回退 raw-address: %q", folded)
	}
	label, _ := art["symbolization"].(string)
	if label != "kernel=kallsyms, user=per-pid-elf-symtab+raw-address" {
		t.Fatalf("全机 symbolization = %q", label)
	}
	stats := art["user_symbolization"].(map[string]any)
	if stats["symbolized_pids"].(int) < 1 || stats["failed_pids"].(int) < 1 {
		t.Fatalf("stats = %v", stats)
	}
	events := em.eventsSnapshot()
	if len(events) == 0 || events[0].Kind != Kind || events[0].Value != 2 {
		t.Fatalf("profile.oncpu events = %+v", events)
	}
}

// TestPIDSymCacheMultipleMappingsPerPID 同一 PID 的多可执行映射（主程序 +
// 动态库形态，各自独立 PIE/ASLR 基址）都能各自解析。
func TestPIDSymCacheMultipleMappingsPerPID(t *testing.T) {
	binPath := writeELFFixture(t)
	libPath := writeELFFixture(t)
	const startBin, startLib = uint64(0x600000), uint64(0x7f0000000000)
	orig := readProcMaps
	t.Cleanup(func() { readProcMaps = orig })
	readProcMaps = func(pid int) ([]byte, error) {
		return []byte(mapsLineFor(startBin, binPath) + mapsLineFor(startLib, libPath)), nil
	}
	p := &Probe{ksyms: ksym.NewSource(strSource(kallsymsFixture)), debuginfo: debuginfoOptions{}}
	p.pidSyms = newPIDSymCache(4, p.debuginfo)
	got := p.foldChainForPID(777, []uint64{startBin + 0x10, startLib + 0x50})
	if got != "foo;bar+0x10" {
		t.Fatalf("多映射折叠 = %q", got) // startLib+0x50 → foff 0x250 → bar(0x240)+0x10
	}
	if label := p.pidSyms.symbolizationLabel(); label != "kernel=kallsyms, user=per-pid-elf-symtab" {
		t.Fatalf("label = %q", label)
	}
}
