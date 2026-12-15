package bridge

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// testCfg 用代码构造 AppConfig（FillDefaults 补缺省），与 yml 形态同构。
func testCfg(exporters ...*Exporter) *AppConfig {
	cfg := &AppConfig{}
	cfg.App.PushIntervalSec = 60
	cfg.App.LogLevel = "error"
	cfg.Bridge = testGlobals()
	for _, e := range exporters {
		cfg.Exporters = append(cfg.Exporters, e)
	}
	if err := cfg.FillDefaults(); err != nil {
		panic(err)
	}
	return cfg
}

type flatSample struct {
	name   string
	value  float64
	hasNum bool
	tags   map[string]string
	tsNs   uint64
}

// drainMetrics 取走缓冲并拍平（含自观测指标，按名字前缀区分）。
func drainMetrics(buf *ItemBuffer) []flatSample {
	var out []flatSample
	for _, item := range buf.TakeAll() {
		for _, g := range item.Groups {
			for _, m := range g.Metrics {
				fs := flatSample{name: m.Name, tags: m.Tags, tsNs: m.TsNs}
				if m.NumValue != nil {
					fs.value = *m.NumValue
					fs.hasNum = true
				}
				out = append(out, fs)
			}
		}
	}
	return out
}

func findSamples(all []flatSample, name string) []flatSample {
	var out []flatSample
	for _, s := range all {
		if s.name == name {
			out = append(out, s)
		}
	}
	return out
}

func tagsEqual(got, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

// countingStub 是可数命中的 httptest 桩：/metrics 与 /probe 返回同一 body。
func countingStub(t *testing.T, body string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

const richBody = `# TYPE cpu_seconds counter
cpu_seconds{cpu="0",mode="idle",uuid="SECRET"} 5
# TYPE node_filefd_allocated gauge
node_filefd_allocated 100
# TYPE node_filefd_maximum gauge
node_filefd_maximum 4096
# TYPE other_metric gauge
other_metric 1
# TYPE demo_hist histogram
demo_hist_bucket{le="0.5"} 1
demo_hist_bucket{le="+Inf"} 2
demo_hist_sum 3
demo_hist_count 2
# TYPE bulk_1 gauge
bulk_1 1
# TYPE bulk_2 gauge
bulk_2 2
# TYPE bulk_3 gauge
bulk_3 3
# TYPE bulk_4 gauge
bulk_4 4
# TYPE bulk_5 gauge
bulk_5 5
`

// TestRuntimeDisabledZeroActivity：enabled=false → 零子进程、零抓取、零序列
// （验收：开关关闭用例红绿可判）。
func TestRuntimeDisabledZeroActivity(t *testing.T) {
	stub, hits := countingStub(t, "m 1\n")
	port := freePort(t)
	cfg := testCfg(
		&Exporter{Name: "off_exec", Enabled: false, Exec: &Exec{
			Path: filepath.Join(t.TempDir(), "no-such-binary"),
			Args: []string{"--web.listen-address=127.0.0.1:" + itoa(port)},
		}, Port: port},
		&Exporter{Name: "off_endpoint", Enabled: false, Endpoint: stub.URL},
		&Exporter{Name: "off_probes", Enabled: false, Endpoint: stub.URL,
			Probes: []*Probe{{Target: "a:1", Module: "m", IntervalSec: 0.02}}},
	)
	buf := NewItemBuffer(1000)
	rt := NewRuntime(cfg, buf)
	if err := rt.Start(); err != nil {
		t.Fatalf("Start with all disabled: %v", err)
	}
	time.Sleep(250 * time.Millisecond)
	rt.Stop()

	if got := rt.SpawnedTotal(); got != 0 {
		t.Errorf("SpawnedTotal = %d, want 0 (disabled must not spawn)", got)
	}
	if got := hits.Load(); got != 0 {
		t.Errorf("stub hits = %d, want 0 (disabled must not scrape/probe)", got)
	}
	if buf.Len() != 0 {
		t.Errorf("buffer = %d items, want 0 series (disabled must emit nothing)", buf.Len())
	}
	states := rt.States()
	for _, name := range []string{"off_exec", "off_endpoint", "off_probes"} {
		if st := states[name]; st.Status != StatusDisabled {
			t.Errorf("state[%s] = %s, want disabled", name, st.Status)
		}
	}
}

// TestRuntimeEndpointScrape：endpoint 模式 e2e——指标名/值/标签正确，
// allow/deny、label_deny、max_series 截断+计数、histogram 跳过计数。
func TestRuntimeEndpointScrape(t *testing.T) {
	srv, hits := countingStub(t, richBody)
	cfg := testCfg(
		&Exporter{
			Name:        "stub_rich",
			Enabled:     true,
			Endpoint:    srv.URL,
			IntervalSec: 1,
			MetricAllow: []string{`^cpu_seconds$`, `^node_filefd_`},
			MetricDeny:  []string{`_maximum$`},
			LabelDeny:   []string{`^uuid$`},
			MaxSeries:   100,
		},
		&Exporter{
			Name:        "stub_bulk",
			Enabled:     true,
			Endpoint:    srv.URL + "/", // 尾斜杠归一化
			IntervalSec: 1,
			MetricAllow: []string{`^bulk_`},
			MaxSeries:   3,
		},
	)
	buf := NewItemBuffer(5000)
	rt := NewRuntime(cfg, buf)
	startNs := time.Now().UnixNano()
	if err := rt.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	all := drainMetrics(buf)
	rt.Stop()

	if hits.Load() < 2 {
		t.Errorf("stub hits = %d, want >= 2 (two exporters one round)", hits.Load())
	}

	// exporter A：allow+deny+label_deny 生效
	cpu := findSamples(all, "cpu_seconds")
	if len(cpu) != 1 {
		t.Fatalf("cpu_seconds samples = %d, want 1", len(cpu))
	}
	if !cpu[0].hasNum || cpu[0].value != 5 {
		t.Errorf("cpu_seconds value = %v, want 5", cpu[0].value)
	}
	if !tagsEqual(cpu[0].tags, map[string]string{"cpu": "0", "mode": "idle"}) {
		t.Errorf("cpu_seconds tags = %v, want uuid stripped", cpu[0].tags)
	}
	ffd := findSamples(all, "node_filefd_allocated")
	if len(ffd) != 1 || ffd[0].value != 100 {
		t.Errorf("node_filefd_allocated wrong: %+v", ffd)
	}
	if len(findSamples(all, "node_filefd_maximum")) != 0 {
		t.Errorf("node_filefd_maximum must be denied")
	}
	if len(findSamples(all, "other_metric")) != 0 {
		t.Errorf("other_metric must be denied by allow list")
	}
	if len(findSamples(all, "demo_hist_bucket")) != 0 {
		t.Errorf("histogram buckets must not be unrolled")
	}
	// exporter B：max_series 截断 5→3 + dropped 计数
	var bulk int
	for _, s := range all {
		if strings.HasPrefix(s.name, "bulk_") {
			bulk++
		}
	}
	if bulk != 3 {
		t.Errorf("bulk_ series = %d, want 3 (max_series truncation)", bulk)
	}
	dropped := findSamples(all, MetricScrapeDroppedTotal)
	var bulkDropped bool
	for _, d := range dropped {
		if d.tags["exporter"] == "stub_bulk" && d.value == 2 {
			bulkDropped = true
		}
	}
	if !bulkDropped {
		t.Errorf("scrape_dropped_total for stub_bulk = want 2, samples: %v", dropped)
	}
	// histogram 跳过计数（stub_rich 一轮 1 条 family 样本）
	skips := findSamples(all, MetricScrapeSkippedTotal)
	var histSkip bool
	for _, s := range skips {
		if s.tags["exporter"] == "stub_rich" && s.tags["kind"] == "histogram" && s.value == 1 {
			histSkip = true
		}
	}
	if !histSkip {
		t.Errorf("scrape_skipped_total{kind=histogram}=1 missing: %v", skips)
	}
	// TsNs = 抓取时刻（不早于 Start 时刻）
	for _, s := range all {
		if s.tsNs != 0 && s.tsNs < uint64(startNs) {
			t.Errorf("metric %s TsNs %d < start %d", s.name, s.tsNs, startNs)
		}
	}
	// scrape_success 自观测
	for _, name := range []string{"stub_rich", "stub_bulk"} {
		found := false
		for _, s := range findSamples(all, MetricScrapeSuccess) {
			if s.tags["exporter"] == name && s.value == 1 {
				found = true
			}
		}
		if !found {
			t.Errorf("scrape_success=1 missing for %s", name)
		}
	}
}

// TestRuntimeRejectsNonLoopbackEndpoint：endpoint 非回环被拒。
func TestRuntimeRejectsNonLoopbackEndpoint(t *testing.T) {
	cfg := testCfg(&Exporter{
		Name: "bad_url", Enabled: true, Endpoint: "http://10.0.0.5:9100/metrics",
	})
	buf := NewItemBuffer(100)
	rt := NewRuntime(cfg, buf)
	if err := rt.Start(); err != nil {
		t.Fatalf("Start (config rejection is not a Start error): %v", err)
	}
	st := rt.States()["bad_url"]
	if st.Status != StatusUnsupported || st.Reason != ReasonEndpointNotLoopback {
		t.Errorf("state = %+v, want unsupported/%s", st, ReasonEndpointNotLoopback)
	}
	if rt.SpawnedTotal() != 0 {
		t.Errorf("SpawnedTotal = %d, want 0", rt.SpawnedTotal())
	}
	rt.Stop()
}

// TestRuntimeExecConfigRejections：exec 配置不合规的三种拒绝。
func TestRuntimeExecConfigRejections(t *testing.T) {
	fake := filepath.Join(t.TempDir(), "bin")
	cases := []struct {
		name   string
		exp    *Exporter
		reason string
	}{
		{
			"non_loopback_bind",
			&Exporter{Name: "wild", Enabled: true, Exec: &Exec{Path: fake,
				Args: []string{"--web.listen-address=0.0.0.0:9101"}}, Port: 9101},
			ReasonListenNotLoopback,
		},
		{
			"missing_listen_flag",
			&Exporter{Name: "silent", Enabled: true, Exec: &Exec{Path: fake,
				Args: []string{"--collector.stat"}}, Port: 9101},
			ReasonListenUnverifiable,
		},
		{
			"port_mismatch",
			&Exporter{Name: "mismatch", Enabled: true, Exec: &Exec{Path: fake,
				Args: []string{"--web.listen-address=127.0.0.1:9101"}}, Port: 9102},
			ReasonListenPortMismatch,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := testCfg(c.exp)
			buf := NewItemBuffer(100)
			rt := NewRuntime(cfg, buf)
			if err := rt.Start(); err != nil {
				t.Fatalf("Start: %v", err)
			}
			st := rt.States()[c.exp.Name]
			if st.Status != StatusUnsupported || st.Reason != c.reason {
				t.Errorf("state = %+v, want unsupported/%s", st, c.reason)
			}
			if rt.SpawnedTotal() != 0 {
				t.Errorf("SpawnedTotal = %d, want 0", rt.SpawnedTotal())
			}
			rt.Stop()
		})
	}
}

// TestRuntimeStartupConflict：两 exporter 同名+同标签 → 启动期报错拒绝。
func TestRuntimeStartupConflict(t *testing.T) {
	body := "# TYPE dup_metric counter\ndup_metric{lbl=\"x\"} 1\n"
	srvA, _ := countingStub(t, body)
	srvB, _ := countingStub(t, body)
	// 同名不同标签集的第三个实例：允许共存（D3）
	srvC, _ := countingStub(t, "# TYPE dup_metric counter\ndup_metric{lbl=\"y\"} 2\n")
	cfg := testCfg(
		&Exporter{Name: "dup_a", Enabled: true, Endpoint: srvA.URL, IntervalSec: 1},
		&Exporter{Name: "dup_b", Enabled: true, Endpoint: srvB.URL, IntervalSec: 1},
		&Exporter{Name: "dup_c", Enabled: true, Endpoint: srvC.URL, IntervalSec: 1},
	)
	buf := NewItemBuffer(1000)
	rt := NewRuntime(cfg, buf)
	err := rt.Start()
	if err == nil {
		t.Fatalf("Start = nil error, want duplicate series conflict error")
	}
	if !strings.Contains(err.Error(), "dup_metric") {
		t.Errorf("error lacks conflict context: %v", err)
	}
	states := rt.States()
	var running, conflict int
	for _, name := range []string{"dup_a", "dup_b"} {
		switch states[name].Status {
		case StatusRunning:
			running++
		case StatusConflict:
			conflict++
		}
	}
	if running != 1 || conflict != 1 {
		t.Errorf("states a/b = %s/%s, want exactly one running one conflict",
			states["dup_a"].Status, states["dup_b"].Status)
	}
	if states["dup_c"].Status != StatusRunning {
		t.Errorf("dup_c (different labels) must keep running, got %s", states["dup_c"].Status)
	}
	all := drainMetrics(buf)
	if len(findSamples(all, "dup_metric")) < 2 {
		// owner 的序列 + 不同标签的 dup_c 序列
		t.Errorf("dup_metric samples = %d, want >= 2 (owner + distinct-label)", len(findSamples(all, "dup_metric")))
	}
	rt.Stop()
}

// TestRuntimeProbeScheduler：probe 调度——probe_success/duration 指标与
// target/module 标签正确，短 interval 加速验证周期调度。
func TestRuntimeProbeScheduler(t *testing.T) {
	probeBody := "# TYPE probe_success gauge\nprobe_success 1\n" +
		"# TYPE probe_duration_seconds gauge\nprobe_duration_seconds 0.042\n"
	var hitsA, hitsB atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if r.URL.Path == "/probe" {
			switch r.URL.Query().Get("module") {
			case "mod_a":
				hitsA.Add(1)
			case "mod_b":
				hitsB.Add(1)
			default:
				t.Errorf("unexpected probe module %q", r.URL.Query().Get("module"))
			}
		}
		_, _ = w.Write([]byte(probeBody))
	}))
	defer srv.Close()

	cfg := testCfg(&Exporter{
		Name:     "blackbox_stub",
		Enabled:  true,
		Endpoint: srv.URL,
		Probes: []*Probe{
			{Target: "example.com:53", Module: "mod_a", IntervalSec: 0.02},
			{Target: "127.0.0.1:6443", Module: "mod_b", IntervalSec: 0.05},
		},
	})
	buf := NewItemBuffer(10000)
	rt := NewRuntime(cfg, buf)
	if err := rt.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	rt.Stop()

	if hitsA.Load() < 2 {
		t.Errorf("mod_a hits = %d, want >= 2 (interval 20ms over 200ms)", hitsA.Load())
	}
	if hitsB.Load() < 1 {
		t.Errorf("mod_b hits = %d, want >= 1", hitsB.Load())
	}
	all := drainMetrics(buf)
	success := findSamples(all, "probe_success")
	if len(success) < 2 {
		t.Fatalf("probe_success samples = %d, want >= 2", len(success))
	}
	seen := map[string]bool{}
	for _, s := range success {
		if s.value != 1 {
			t.Errorf("probe_success = %v, want 1", s.value)
		}
		key := s.tags["target"] + "/" + s.tags["module"]
		seen[key] = true
	}
	if !seen["example.com:53/mod_a"] || !seen["127.0.0.1:6443/mod_b"] {
		t.Errorf("target/module tag pairs wrong: %v", seen)
	}
	durs := findSamples(all, "probe_duration_seconds")
	if len(durs) == 0 || durs[0].value != 0.042 {
		t.Errorf("probe_duration_seconds wrong: %+v", durs)
	}
}

// TestRuntimeCapabilityMissing：无设备 → unsupported、零子进程；满足 → 正常跑。
func TestRuntimeCapabilityMissing(t *testing.T) {
	srv, hits := countingStub(t, "m 1\n")
	missingFile := filepath.Join(t.TempDir(), "no-driver-dir")
	cfg := testCfg(
		&Exporter{
			Name:     "gpu_missing",
			Enabled:  true,
			Endpoint: srv.URL,
			Requires: &Requirements{AnyOf: []Requirement{
				{Kind: "file", Value: missingFile},
				{Kind: "command", Value: "no-such-cmd-exporter-bridge-xyz"},
			}},
		},
		&Exporter{
			Name:     "cap_ok",
			Enabled:  true,
			Endpoint: srv.URL,
			Requires: &Requirements{AnyOf: []Requirement{
				{Kind: "file", Value: t.TempDir()}, // 目录存在即满足
			}},
			MetricAllow: []string{`^m$`},
			IntervalSec: 1,
		},
	)
	buf := NewItemBuffer(1000)
	rt := NewRuntime(cfg, buf)
	if err := rt.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	st := rt.States()["gpu_missing"]
	if st.Status != StatusUnsupported || st.Reason != ReasonCapabilityMissing {
		t.Errorf("state[gpu_missing] = %+v, want unsupported/%s", st, ReasonCapabilityMissing)
	}
	if rt.SpawnedTotal() != 0 {
		t.Errorf("SpawnedTotal = %d, want 0", rt.SpawnedTotal())
	}
	all := drainMetrics(buf)
	found := false
	for _, s := range findSamples(all, MetricExporterUnsupported) {
		if s.tags["exporter"] == "gpu_missing" && s.tags["reason"] == ReasonCapabilityMissing && s.value == 1 {
			found = true
		}
	}
	if !found {
		t.Errorf("exporter_unsupported{gpu_missing,capability_missing} missing")
	}
	// 能力满足的实例照常抓取
	found = false
	for _, s := range findSamples(all, "m") {
		if s.value == 1 {
			found = true
		}
	}
	if !found {
		t.Errorf("capability-satisfied instance must scrape (metric m missing)")
	}
	// 不满足的实例零抓取（cap_ok 与 gpu_missing 共用 stub：命中数应恰好
	// 为 cap_ok 的轮数，>=1 且远小于持续拨测数）
	if hits.Load() == 0 {
		t.Errorf("stub hits = 0, want >= 1 from cap_ok")
	}
	rt.Stop()
}

// TestRuntimeGroupsEmptyUnsupported：#101 D1——groups 默认空 → unsupported。
func TestRuntimeGroupsEmptyUnsupported(t *testing.T) {
	cfg := testCfg(&Exporter{
		Name: "proc_no_groups", Enabled: true, Endpoint: "http://127.0.0.1:9256",
		RequireGroups: true,
	})
	buf := NewItemBuffer(100)
	rt := NewRuntime(cfg, buf)
	if err := rt.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	st := rt.States()["proc_no_groups"]
	if st.Status != StatusUnsupported || st.Reason != ReasonGroupsEmpty {
		t.Errorf("state = %+v, want unsupported/%s", st, ReasonGroupsEmpty)
	}
	rt.Stop()
}

// TestRuntimeExecEndToEnd：exec 模式全链路——helper 子进程 /metrics 内容
// 入库；Stop 后子进程被回收（context 取消传导）。
func TestRuntimeExecEndToEnd(t *testing.T) {
	helper := buildHelper(t)
	port := freePort(t)
	metricsFile := filepath.Join(t.TempDir(), "metrics.txt")
	body := "# TYPE node_load1 gauge\nnode_load1 0.5\n" +
		"# TYPE node_cpu_seconds_total counter\nnode_cpu_seconds_total{cpu=\"0\",mode=\"idle\"} 12345.5\n"
	if err := os.WriteFile(metricsFile, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := testCfg(&Exporter{
		Name:    "node_like",
		Enabled: true,
		Exec: &Exec{
			Path: helper,
			Args: []string{
				"-addr", "127.0.0.1:" + itoa(port),
				// 底座强制校验：exec 实例必须显式声明回环监听（fail-closed）
				"--web.listen-address=127.0.0.1:" + itoa(port),
				"-metrics-file", metricsFile,
			},
		},
		Port:        port,
		IntervalSec: 1,
	})
	buf := NewItemBuffer(1000)
	rt := NewRuntime(cfg, buf)
	if err := rt.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if rt.SpawnedTotal() != 1 {
		t.Errorf("SpawnedTotal = %d, want 1", rt.SpawnedTotal())
	}
	if len(rt.runs) != 1 || rt.runs[0].sup == nil {
		t.Fatalf("exec run missing: states=%v", rt.States())
	}
	pid := rt.runs[0].sup.PID()
	if pid <= 0 {
		t.Fatalf("no child pid")
	}
	// 首轮屏障已保证抓取完成
	all := drainMetrics(buf)
	load := findSamples(all, "node_load1")
	if len(load) != 1 || load[0].value != 0.5 {
		t.Errorf("node_load1 = %+v, want 0.5", load)
	}
	cpu := findSamples(all, "node_cpu_seconds_total")
	if len(cpu) != 1 || cpu[0].value != 12345.5 ||
		!tagsEqual(cpu[0].tags, map[string]string{"cpu": "0", "mode": "idle"}) {
		t.Errorf("node_cpu_seconds_total wrong: %+v", cpu)
	}
	st := rt.States()["node_like"]
	if st.Status != StatusRunning {
		t.Errorf("state = %s, want running", st.Status)
	}
	rt.Stop()
	waitCond(t, 3*time.Second, "child reaped after runtime stop", func() bool { return !pidAlive(pid) })
}

// TestRuntimeExecMissingBinary：二进制缺失 → unsupported、零子进程、不空转。
func TestRuntimeExecMissingBinary(t *testing.T) {
	port := freePort(t)
	cfg := testCfg(&Exporter{
		Name:    "ghost_node",
		Enabled: true,
		Exec: &Exec{
			Path: filepath.Join(t.TempDir(), "no-such-node-exporter"),
			Args: []string{"--web.listen-address=127.0.0.1:" + itoa(port)},
		},
		Port: port,
	})
	buf := NewItemBuffer(100)
	rt := NewRuntime(cfg, buf)
	if err := rt.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitCond(t, 3*time.Second, "unsupported after spawn failure", func() bool {
		return rt.States()["ghost_node"].Status == StatusUnsupported
	})
	st := rt.States()["ghost_node"]
	if st.Reason != ReasonExecStartFailed {
		t.Errorf("reason = %s, want %s", st.Reason, ReasonExecStartFailed)
	}
	if rt.SpawnedTotal() != 0 {
		t.Errorf("SpawnedTotal = %d, want 0", rt.SpawnedTotal())
	}
	rt.Stop()
}

// TestItemBufferOverflow：超上限丢最旧。
func TestItemBufferOverflow(t *testing.T) {
	buf := NewItemBuffer(3)
	for i := 0; i < 5; i++ {
		buf.Add([]*agent.MetricsData{{
			TsNs:   uint64(i),
			Groups: []*agent.MetricGroup{{Name: GroupName, Metrics: []*agent.Metric{{Name: fmt.Sprintf("m%d", i)}}}},
		}})
	}
	items := buf.TakeAll()
	if len(items) != 3 {
		t.Fatalf("items = %d, want 3", len(items))
	}
	if items[0].TsNs != 2 || items[2].TsNs != 4 {
		t.Errorf("oldest items not dropped: TsNs = %d..%d, want 2..4", items[0].TsNs, items[2].TsNs)
	}
	if buf.Len() != 0 {
		t.Errorf("TakeAll must empty the buffer")
	}
}
