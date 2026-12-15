package overhead

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/budget"
)

func u64(v uint64) *uint64 { return &v }

type fakeEmitter struct {
	mu      sync.Mutex
	records []map[string]any
}

func (f *fakeEmitter) EmitSensorRecord(name string, fields map[string]any) error {
	rec := map[string]any{"record": name}
	for k, v := range fields {
		rec[k] = v
	}
	f.mu.Lock()
	f.records = append(f.records, rec)
	f.mu.Unlock()
	return nil
}

func (f *fakeEmitter) snapshot() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.records...)
}

func TestParseProcStatus(t *testing.T) {
	fixture := []byte("Name:\tebpf_sensor\nState:\tS (sleeping)\nVmRSS:\t   20480 kB\nThreads:\t7\n")
	rss, ok, reason := parseProcStatus(fixture)
	if !ok || rss != 20480*1024 || reason != "" {
		t.Fatalf("parseProcStatus = (%d, %v, %q), want %d", rss, ok, reason, 20480*1024)
	}
	if _, ok, reason := parseProcStatus([]byte("Name:\tx\nVmSize:\t1 kB\n")); ok || reason == "" {
		t.Fatalf("缺 VmRSS 应 ok=false + 原因: %v %q", ok, reason)
	}
	if _, ok, reason := parseProcStatus([]byte("VmRSS:\t abc kB\n")); ok || reason == "" {
		t.Fatalf("非数值 VmRSS 应失败: %v %q", ok, reason)
	}
	if _, ok, _ := parseProcStatus([]byte("VmRSS:\n")); ok {
		t.Fatal("空 VmRSS 行应失败")
	}
}

func TestParseProcStat(t *testing.T) {
	// comm 含空格与括号：必须从最后一个 ')' 后切分。
	fixture := []byte("1234 (ebpf (sensor) 1) S 1 1234 1234 0 -1 4194560 100 0 0 0 150 25 0 0 20 0 7 0 12345 67890 100 0\n")
	u, s, err := parseProcStat(fixture)
	if err != nil {
		t.Fatalf("parseProcStat: %v", err)
	}
	if u != 150 || s != 25 {
		t.Fatalf("utime/stime = %d/%d, want 150/25", u, s)
	}
	if _, _, err := parseProcStat([]byte("no paren")); err == nil {
		t.Fatal("缺 comm 终止符应报错")
	}
	if _, _, err := parseProcStat([]byte("1 (x) S 1 2 3")); err == nil {
		t.Fatal("字段不足应报错")
	}
	bad := []byte("1 (x) S 1 1 1 1 1 1 1 1 1 1 xx 2\n")
	if _, _, err := parseProcStat(bad); err == nil {
		t.Fatal("非数值 utime 应报错")
	}
}

// TestDisabledByDefaultNoSampling 默认关闭（interval=0）不构造采样器、不启动
// 采样循环、不产出任何记录（#83 验收：用例红绿可判）。
func TestDisabledByDefaultNoSampling(t *testing.T) {
	if DefaultInterval != 0 {
		t.Fatalf("DefaultInterval = %v, want 0（默认关）", DefaultInterval)
	}
	em := &fakeEmitter{}
	if s := New(em, 0, []Target{{Name: "sched_runqlat"}}, nil); s != nil {
		t.Fatal("interval=0 时 New 应返回 nil（不启动采样循环）")
	}
	if s := New(em, -time.Second, nil, nil); s != nil {
		t.Fatal("负 interval 应返回 nil")
	}
	if s := New(nil, 30*time.Second, nil, nil); s != nil {
		t.Fatal("em=nil 应返回 nil")
	}
	// 即使误用零值 Sampler 调 Run，也必须立即返回且不发射。
	s := &Sampler{interval: 0, em: em}
	s.Run(context.Background())
	if len(em.snapshot()) != 0 {
		t.Fatalf("关闭状态不应发射记录: %v", em.snapshot())
	}
}

type fakeCloser struct{ closed bool }

func (f *fakeCloser) Close() error { f.closed = true; return nil }

func TestDetectBPFStats(t *testing.T) {
	origEnable, origSysctl := enableStatsFn, readSysctlFn
	defer func() { enableStatsFn, readSysctlFn = origEnable, origSysctl }()

	// 1) BPF_ENABLE_STATS 成功：字段可用，Close 归还。
	closer := &fakeCloser{}
	enableStatsFn = func() (io.Closer, error) { return closer, nil }
	readSysctlFn = func() (string, error) { return "0", nil }
	st := detectBPFStats()
	if !st.Available || !st.Enabled || st.Source != "BPF_ENABLE_STATS" {
		t.Fatalf("enable 成功状态 = %+v", st)
	}
	st.close()
	if !closer.closed {
		t.Fatal("close 应关闭 EnableStats fd")
	}

	// 2) 老内核（EnableStats 失败 + sysctl 不存在）：字段缺席 + 结构化 reason。
	enableStatsFn = func() (io.Closer, error) { return nil, errors.New("EINVAL") }
	readSysctlFn = func() (string, error) { return "", errors.New("no such file") }
	st = detectBPFStats()
	if st.Available || st.Enabled || !strings.Contains(st.Reason, "unavailable") || !strings.Contains(st.Reason, "5.8") {
		t.Fatalf("老内核状态 = %+v", st)
	}

	// 3) sysctl=0：字段存在但未采集 → 显式 bpf_stats_disabled。
	readSysctlFn = func() (string, error) { return "0", nil }
	st = detectBPFStats()
	if st.Available || st.Enabled || !strings.Contains(st.Reason, "bpf_stats_disabled") {
		t.Fatalf("stats 关闭状态 = %+v", st)
	}

	// 4) sysctl=1：系统已开启 → 可用。
	readSysctlFn = func() (string, error) { return "1", nil }
	st = detectBPFStats()
	if !st.Available || !st.Enabled || !strings.Contains(st.Source, "sysctl") {
		t.Fatalf("sysctl=1 状态 = %+v", st)
	}
}

func TestBuildRecordWithStatsDeltas(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	now := t0.Add(30 * time.Second)
	prev := observation{
		Proc: procObs{RSSBytes: u64(1024), UtimeTicks: u64(100), StimeTicks: u64(10)},
		Probes: []probeObs{{
			Probe: "sched_runqlat",
			Programs: []progObs{
				{Name: "tp_switch", RunTimeNs: u64(1000), RunCnt: u64(10)},
				{Name: "tp_wakeup", RunTimeNs: u64(200), RunCnt: u64(4)},
			},
			Maps: []mapObs{{Name: "runq_hist", MemlockBytes: u64(300)}},
		}},
	}
	cur := observation{
		Proc: procObs{RSSBytes: u64(10 * 1024 * 1024), UtimeTicks: u64(130), StimeTicks: u64(20)},
		Probes: []probeObs{{
			Probe: "sched_runqlat",
			Programs: []progObs{
				{Name: "tp_switch", RunTimeNs: u64(1500), RunCnt: u64(20)},
				{Name: "tp_wakeup", RunTimeNs: u64(250), RunCnt: u64(5)},
			},
			Maps: []mapObs{{Name: "runq_hist", MemlockBytes: u64(400)}},
		}},
	}
	stats := &bpfStatsState{Available: true, Enabled: true, Source: "BPF_ENABLE_STATS"}
	b := budgetSnapshot{Available: true, Limit: 32 << 20, Used: 1000, PerProbe: map[string]int64{"sched_runqlat": 500}}
	estimates := map[string]map[string]int64{"sched_runqlat": {"runq_hist": 300}}

	rec := buildRecord(prev, cur, t0, now, 30*time.Second, stats, b, estimates)
	if rec["observed_at"] != "2023-11-14T22:13:50Z" || rec["interval_s"] != 30.0 || rec["window_s"] != 30.0 {
		t.Fatalf("顶层窗口字段错误: %v %v %v", rec["observed_at"], rec["interval_s"], rec["window_s"])
	}
	proc := rec["process"].(map[string]any)
	if proc["rss_bytes"] != uint64(10*1024*1024) || proc["rss_kib"] != uint64(10*1024) {
		t.Fatalf("rss 字段 = %v", proc)
	}
	// (30+10) ticks / 100 / 30s * 100 = 1.333...%
	util, ok := proc["cpu_util_percent"].(float64)
	if !ok || util < 1.33 || util > 1.34 {
		t.Fatalf("cpu_util_percent = %v", proc["cpu_util_percent"])
	}
	if proc["cpu_user_seconds"] != 1.3 || proc["cpu_system_seconds"] != 0.2 {
		t.Fatalf("cpu 秒口径 = %v", proc)
	}

	probes := rec["probes"].([]map[string]any)
	if len(probes) != 1 {
		t.Fatalf("probes = %v", probes)
	}
	pr := probes[0]
	if pr["probe"] != "sched_runqlat" || pr["run_time_quality"] != "valid" {
		t.Fatalf("probe 聚合 = %v", pr)
	}
	if pr["run_time_ns"] != uint64(1750) || pr["run_cnt"] != uint64(25) {
		t.Fatalf("run_time 累计 = %v / %v", pr["run_time_ns"], pr["run_cnt"])
	}
	if pr["run_time_ns_delta"] != uint64(550) || pr["run_cnt_delta"] != uint64(11) {
		t.Fatalf("run_time 窗口差分 = %v / %v", pr["run_time_ns_delta"], pr["run_cnt_delta"])
	}
	if pr["map_actual_bytes"] != uint64(400) || pr["map_estimate_bytes"] != int64(500) ||
		pr["map_headroom_bytes"] != int64(100) {
		t.Fatalf("map 字段 = %v / %v / %v", pr["map_actual_bytes"], pr["map_estimate_bytes"], pr["map_headroom_bytes"])
	}
	bud := rec["map_budget"].(map[string]any)
	if bud["map_budget_limit"] != int64(32<<20) || bud["map_budget_used"] != int64(1000) ||
		bud["map_budget_remaining_bytes"] != int64(32<<20-1000) {
		t.Fatalf("map_budget = %v", bud)
	}
	// 指标数组：全部字典指标都被覆盖，且标签只有 probe（有界枚举）。
	metrics := rec["metrics"].([]map[string]any)
	names := map[string]bool{}
	for _, m := range metrics {
		names[m["name"].(string)] = true
		if labels, ok := m["labels"].(map[string]any); ok {
			for k, v := range labels {
				if k != "probe" {
					t.Fatalf("指标标签只能用 probe: %v", labels)
				}
				if _, ok := v.(string); !ok {
					t.Fatalf("probe 标签应为字符串: %v", labels)
				}
			}
		}
	}
	for _, want := range MetricDictionary {
		if !names[want] {
			t.Errorf("fixture 未产出字典指标 %q: %v", want, names)
		}
	}
	if _, err := json.Marshal(rec); err != nil {
		t.Fatalf("record 应可 JSON 序列化: %v", err)
	}
}

// TestUnsupportedFieldsAbsentNotZero 缺字段时字段缺席 + 结构化 reason（绝不伪造 0）。
func TestUnsupportedFieldsAbsentNotZero(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	stats := &bpfStatsState{
		Available: false, Enabled: false, Source: "unsupported",
		Reason: "run_time_ns/run_cnt unavailable: kernel lacks bpf_prog_info.run_time_ns",
	}
	prev := observation{Probes: []probeObs{{Probe: "sched_runqlat"}}}
	cur := observation{
		Proc: procObs{RSSReason: "permission denied", CPUReason: "no /proc/self/stat"},
		Probes: []probeObs{{
			Probe: "sched_runqlat",
			Programs: []progObs{{
				Name:   "tp_switch",
				Reason: stats.Reason,
			}},
			Maps: []mapObs{{
				Name:   "runq_hist",
				Reason: "map memlock bytes unavailable",
			}},
		}},
	}
	rec := buildRecord(prev, cur, t0, t0.Add(30*time.Second), 30*time.Second, stats,
		budgetSnapshot{Reason: "map budget unavailable (nil)"}, nil)
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("decode: %v", err)
	}
	proc := decoded["process"].(map[string]any)
	for _, absent := range []string{"rss_bytes", "cpu_user_ticks", "cpu_util_percent"} {
		if _, exists := proc[absent]; exists {
			t.Errorf("process 不应伪造 %q: %v", absent, proc)
		}
	}
	if proc["rss_reason"] == "" || proc["cpu_reason"] == "" {
		t.Fatalf("process 缺字段必须带 reason: %v", proc)
	}
	pr := decoded["probes"].([]any)[0].(map[string]any)
	if pr["run_time_quality"] != "unsupported" {
		t.Fatalf("run_time_quality = %v", pr["run_time_quality"])
	}
	if reason, _ := pr["run_time_reason"].(string); !strings.Contains(reason, "run_time_ns") {
		t.Fatalf("run_time_reason = %v", pr["run_time_reason"])
	}
	for _, absent := range []string{"run_time_ns", "run_cnt", "run_time_ns_delta"} {
		if _, exists := pr[absent]; exists {
			t.Errorf("probe 聚合不应伪造 %q: %v", absent, pr)
		}
	}
	pg := pr["programs"].([]any)[0].(map[string]any)
	for _, absent := range []string{"run_time_ns", "run_cnt", "run_time_ns_delta"} {
		if _, exists := pg[absent]; exists {
			t.Errorf("program 不应伪造 %q: %v", absent, pg)
		}
	}
	if reason, _ := pg["run_time_reason"].(string); !strings.Contains(reason, "run_time_ns") {
		t.Fatalf("program run_time_reason = %v", pg["run_time_reason"])
	}
	mp := pr["maps"].([]any)[0].(map[string]any)
	if _, exists := mp["memlock_bytes"]; exists {
		t.Errorf("map 不应伪造 memlock_bytes: %v", mp)
	}
	if reason, _ := mp["memlock_reason"].(string); reason == "" {
		t.Fatalf("map 缺字段必须带 reason: %v", mp)
	}
	metrics := decoded["metrics"].([]any)
	if len(metrics) != 0 {
		t.Fatalf("字段全缺时不应产出指标: %v", metrics)
	}
}

func TestPartialProgramStatsHonestQuality(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	stats := &bpfStatsState{Available: true, Enabled: true, Source: "BPF_ENABLE_STATS"}
	cur := observation{Probes: []probeObs{{
		Probe: "sched_runqlat",
		Programs: []progObs{
			{Name: "tp_switch", RunTimeNs: u64(10), RunCnt: u64(2)},
			{Name: "tp_wakeup", Reason: "bpf_prog_info query failed: EINVAL"},
		},
	}}}
	rec := buildRecord(observation{}, cur, t0, t0.Add(30*time.Second), 30*time.Second, stats,
		budgetSnapshot{}, nil)
	pr := rec["probes"].([]map[string]any)[0]
	if pr["run_time_quality"] != "partial" {
		t.Fatalf("quality = %v, want partial", pr["run_time_quality"])
	}
	for _, absent := range []string{"run_time_ns", "run_time_ns_delta"} {
		if _, exists := pr[absent]; exists {
			t.Errorf("partial 不应给聚合 %q（避免少算冒充全量）: %v", absent, pr)
		}
	}
	if pr["programs_with_stats"] != 1 || pr["programs_without_stats"] != 1 {
		t.Fatalf("部分统计计数错误: %v", pr)
	}
}

func TestObserveProgramsAndMapsWithFakeQueries(t *testing.T) {
	origProg, origMap := queryProgStats, queryMapStat
	defer func() { queryProgStats, queryMapStat = origProg, origMap }()
	progCalls, mapCalls := 0, 0
	queryProgStats = func(p *ebpf.Program) (ProgStat, error) {
		progCalls++
		return ProgStat{RunTimeNs: 1234, RunCnt: 7}, nil
	}
	queryMapStat = func(m *ebpf.Map) (MapStat, error) {
		mapCalls++
		return MapStat{MemlockBytes: 4096, MemlockOK: true}, nil
	}
	src := Target{Name: "sched_runqlat", Walk: func(visit func(string, string, *ebpf.Program, *ebpf.Map)) {
		visit("program", "tp_switch", &ebpf.Program{}, nil)
		visit("map", "runq_hist", nil, &ebpf.Map{})
	}}
	stats := &bpfStatsState{Available: true, Enabled: true, Source: "BPF_ENABLE_STATS"}
	obs := collectObservation([]Target{src}, stats)
	if len(obs.Probes) != 1 || len(obs.Probes[0].Programs) != 1 || len(obs.Probes[0].Maps) != 1 {
		t.Fatalf("observation 结构错误: %+v", obs)
	}
	pg := obs.Probes[0].Programs[0]
	if pg.Name != "tp_switch" || pg.RunTimeNs == nil || *pg.RunTimeNs != 1234 || *pg.RunCnt != 7 {
		t.Fatalf("program obs = %+v", pg)
	}
	mp := obs.Probes[0].Maps[0]
	if mp.Name != "runq_hist" || mp.MemlockBytes == nil || *mp.MemlockBytes != 4096 {
		t.Fatalf("map obs = %+v", mp)
	}

	// stats 不可用：不调用系统调用、字段缺席 + reason。
	progCalls, mapCalls = 0, 0
	obs = collectObservation([]Target{src}, &bpfStatsState{Available: false, Reason: "old kernel"})
	pg = obs.Probes[0].Programs[0]
	if pg.RunTimeNs != nil || pg.RunCnt != nil || !strings.Contains(pg.Reason, "old kernel") {
		t.Fatalf("不可用时应留下 reason 且字段缺席: %+v", pg)
	}
	if progCalls != 0 {
		t.Fatalf("不可用时不应查询 bpf_prog_info: %d", progCalls)
	}
	// map 查询仍执行（与程序统计可用性无关）。
	if mapCalls != 1 {
		t.Fatalf("map 查询次数 = %d", mapCalls)
	}
}

func TestSamplerRunEmitsRecordAndStops(t *testing.T) {
	origStatus, origStat, origNow := readStatusFile, readStatFile, nowFn
	origProg, origMap := queryProgStats, queryMapStat
	origEnable, origSysctl := enableStatsFn, readSysctlFn
	defer func() {
		readStatusFile, readStatFile, nowFn = origStatus, origStat, origNow
		queryProgStats, queryMapStat = origProg, origMap
		enableStatsFn, readSysctlFn = origEnable, origSysctl
	}()
	readStatusFile = func() ([]byte, error) { return []byte("VmRSS:\t 4096 kB\n"), nil }
	readStatFile = func() ([]byte, error) {
		return []byte("1 (sensor) S 1 1 1 1 1 1 1 1 1 1 12 3 0 0\n"), nil
	}
	nowFn = time.Now
	queryProgStats = func(p *ebpf.Program) (ProgStat, error) { return ProgStat{RunTimeNs: 55, RunCnt: 3}, nil }
	queryMapStat = func(m *ebpf.Map) (MapStat, error) { return MapStat{MemlockBytes: 99, MemlockOK: true}, nil }
	enableStatsFn = func() (io.Closer, error) { return &fakeCloser{}, nil }
	readSysctlFn = func() (string, error) { return "0", nil }

	em := &fakeEmitter{}
	targets := []Target{{
		Name: "sched_runqlat",
		Walk: func(visit func(string, string, *ebpf.Program, *ebpf.Map)) {
			visit("program", "tp_switch", &ebpf.Program{}, nil)
			visit("map", "runq_hist", nil, &ebpf.Map{})
		},
		MapEstimates: map[string]int64{"runq_hist": 128},
	}}
	b := budget.New(1 << 20)
	if err := b.Reserve("sched_runqlat", 256); err != nil {
		t.Fatal(err)
	}
	s := New(em, 5*time.Millisecond, targets, b)
	if s == nil {
		t.Fatal("interval>0 应构造采样器")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	var recs []map[string]any
	for time.Now().Before(deadline) {
		recs = em.snapshot()
		if len(recs) > 0 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ctx 取消后采样循环未退出")
	}
	if len(recs) == 0 {
		t.Fatal("开启后应产出 sensor.overhead 记录")
	}
	rec := recs[0]
	if rec["record"] != RecordName {
		t.Fatalf("record = %v", rec["record"])
	}
	proc := rec["process"].(map[string]any)
	if proc["rss_bytes"] != uint64(4096*1024) {
		t.Fatalf("rss_bytes = %v", proc["rss_bytes"])
	}
	pr := rec["probes"].([]map[string]any)[0]
	if pr["run_time_ns"] != uint64(55) || pr["map_actual_bytes"] != uint64(99) {
		t.Fatalf("probe 字段 = %v", pr)
	}
}
