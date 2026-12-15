package net

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
)

func newSoftnetTaskAt(statPath, softirqsPath string) *SoftnetTask {
	cfg := &config.AppConfig{}
	cfg.Softnet.Enabled = true
	cfg.Softnet.Interval = 10
	task := NewSoftnetTask(cfg)
	task.SoftnetStatPath = statPath
	task.SoftirqsPath = softirqsPath
	return task
}

// hexRow 构造 softnet_stat 一行：n 列，第 i 列 = i+1（16 进制）。
func hexRow(n int) string {
	toks := make([]string, n)
	for i := range toks {
		toks[i] = fmt.Sprintf("%08x", i+1)
	}
	return strings.Join(toks, " ")
}

// softirqsFixture 构造 /proc/softirqs 夹具：全向量 × nCPU，
// 值 = 向量序×10 + CPU 序（NET_RX@cpu0 = 30）。
func softirqsFixture(nCPU int) string {
	var b strings.Builder
	head := make([]string, nCPU)
	for i := range head {
		head[i] = fmt.Sprintf("CPU%d", i)
	}
	b.WriteString("           " + strings.Join(head, "          ") + "\n")
	for vi, v := range DefaultSoftirqVectors {
		vals := make([]string, nCPU)
		for c := range vals {
			vals[c] = fmt.Sprintf("%d", vi*10+c)
		}
		b.WriteString(fmt.Sprintf("%10s: %s\n", v, strings.Join(vals, " ")))
	}
	return b.String()
}

func TestSoftnetCollect15Col(t *testing.T) {
	// v6.6+ 15 列布局：processed/dropped/time_squeeze/cpu_collision(弃用列
	// 内核恒 0)/received_rps/flow_limit_count，col12 为内核标注 CPU 号。
	dir := t.TempDir()
	sp := dir + "/softnet_stat"
	sq := dir + "/softirqs"
	if err := os.WriteFile(sp, []byte(fmt.Sprintf("%s\n%s\n", hexRow(15), hexRow(15))), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sq, []byte(softirqsFixture(2)), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := newSoftnetTaskAt(sp, sq).DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	type key struct {
		name   string
		cpu    string
		vector string
	}
	byKey := map[key]float64{}
	for _, m := range got {
		if m.NumValue == nil {
			continue
		}
		byKey[key{m.Name, m.Tags["cpu"], m.Tags["vector"]}] = *m.NumValue
	}
	// col12 = 0x0d = 13 → cpu 标签应为内核标注的 "13"（而非行序 0）。
	softnetVal := func(name string) float64 { return byKey[key{name, "13", ""}] }
	if v := softnetVal("kernel_monitor.softnet.processed"); v != 1 {
		t.Fatalf("processed = %v, want 1 (col0)", v)
	}
	if v := softnetVal("kernel_monitor.softnet.dropped"); v != 2 {
		t.Fatalf("dropped = %v, want 2 (col1)", v)
	}
	if v := softnetVal("kernel_monitor.softnet.time_squeeze"); v != 3 {
		t.Fatalf("time_squeeze = %v, want 3 (col2)", v)
	}
	if v := softnetVal("kernel_monitor.softnet.cpu_collision"); v != 9 {
		t.Fatalf("cpu_collision = %v, want 9 (col8；新内核为弃用列恒 0、旧内核为真实计数)", v)
	}
	if v := softnetVal("kernel_monitor.softnet.received_rps"); v != 10 {
		t.Fatalf("received_rps = %v, want 10 (col9)", v)
	}
	if v := softnetVal("kernel_monitor.softnet.flow_limit_count"); v != 11 {
		t.Fatalf("flow_limit_count = %v, want 11 (col10)", v)
	}
	// softirqs：10 向量 × 2 CPU = 20 行。
	handled := 0
	for _, m := range got {
		if m.Name == "kernel_monitor.softirqs.handled_total" {
			handled++
			if m.Tags["vector"] == "" || m.Tags["cpu"] == "" {
				t.Fatalf("handled_total missing tags: %+v", m.Tags)
			}
		}
	}
	if handled != len(DefaultSoftirqVectors)*2 {
		t.Fatalf("handled_total rows = %d, want %d", handled, len(DefaultSoftirqVectors)*2)
	}
	// NET_RX 是第 3 个向量（HI/TIMER/NET_TX/NET_RX），值 = 3*10+0 = 30。
	if v := byKey[key{"kernel_monitor.softirqs.handled_total", "0", "NET_RX"}]; v != 30 {
		t.Fatalf("NET_RX cpu0 = %v, want 30", v)
	}
}

// TestSoftnetCollect11Col 旧内核 11 列布局：cpu 标签退回行序（0/1），
// 六列照常导出。
func TestSoftnetCollect11Col(t *testing.T) {
	dir := t.TempDir()
	sp := dir + "/softnet_stat"
	sq := dir + "/softirqs"
	if err := os.WriteFile(sp, []byte(fmt.Sprintf("%s\n%s\n", hexRow(11), hexRow(11))), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sq, []byte(softirqsFixture(2)), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := newSoftnetTaskAt(sp, sq).DoCollect(time.Now())
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	cpuTags := map[string]bool{}
	for _, m := range got {
		if strings.HasPrefix(m.Name, "kernel_monitor.softnet.") {
			cpuTags[m.Tags["cpu"]] = true
		}
	}
	if !cpuTags["0"] || !cpuTags["1"] {
		t.Fatalf("11-col layout must fall back to line order cpu tags, got %v", cpuTags)
	}
}

// TestSoftnetShortRow 3 列短行：只报前 3 列（D2-B 列数不符口径）。
func TestSoftnetShortRow(t *testing.T) {
	dir := t.TempDir()
	sp := dir + "/softnet_stat"
	sq := dir + "/softirqs"
	if err := os.WriteFile(sp, []byte("00000001 00000002 00000003\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sq, []byte(softirqsFixture(1)), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := newSoftnetTaskAt(sp, sq).DoCollect(time.Now())
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	byName := map[string]float64{}
	for _, m := range got {
		if strings.HasPrefix(m.Name, "kernel_monitor.softnet.") {
			byName[m.Name] = *m.NumValue
		}
	}
	if len(byName) != 3 {
		t.Fatalf("short row must yield only first 3 columns, got %v", byName)
	}
	if byName["kernel_monitor.softnet.processed"] != 1 ||
		byName["kernel_monitor.softnet.dropped"] != 2 ||
		byName["kernel_monitor.softnet.time_squeeze"] != 3 {
		t.Fatalf("short row values wrong: %v", byName)
	}
}

// TestSoftirqsVectorParsing 表头 + 向量行解析；白名单外向量过滤。
func TestSoftirqsVectorParsing(t *testing.T) {
	got := parseSoftirqs("                CPU0       CPU1       \n          HI:          0          0\n       TIMER:      12345      23456\n     NET_RX:        100        200\n   UNKNOWN_X:        999        999\n")
	if len(got) != 6 {
		t.Fatalf("want 3 vectors x 2 cpus = 6 samples (UNKNOWN filtered), got %d", len(got))
	}
	byVK := map[string]uint64{}
	for _, s := range got {
		byVK[s.Vector+"@"+s.CPU] = s.Value
	}
	if byVK["TIMER@1"] != 23456 {
		t.Fatalf("TIMER@1 = %v, want 23456", byVK["TIMER@1"])
	}
	if byVK["NET_RX@0"] != 100 {
		t.Fatalf("NET_RX@0 = %v, want 100", byVK["NET_RX@0"])
	}
	if _, ok := byVK["UNKNOWN_X@0"]; ok {
		t.Fatalf("non-whitelisted vector must be filtered")
	}
}

// TestSoftnetUnsupported 文件缺失 → 结构化 unsupported。
func TestSoftnetUnsupported(t *testing.T) {
	dir := t.TempDir()
	sq := dir + "/softirqs"
	if err := os.WriteFile(sq, []byte(softirqsFixture(2)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := newSoftnetTaskAt(dir+"/missing_stat", sq).DoCollect(time.Now()); err == nil {
		t.Fatalf("expected unsupported error for missing softnet_stat")
	}
	if _, err := newSoftnetTaskAt(dir+"/missing_stat", dir+"/missing_softirqs").DoCollect(time.Now()); err == nil {
		t.Fatalf("expected unsupported error for both missing")
	}
}
