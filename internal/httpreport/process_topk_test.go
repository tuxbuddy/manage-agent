package httpreport

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// procStatLine 造一行 /proc/<pid>/stat：字段序号按 proc(5)（utime=14 stime=15
// starttime=22 rss=24），rss 单位是页。
func procStatLine(pid uint64, comm string, utime, stime, starttime uint64, rssPages int64) string {
	fields := []string{
		"S", "1", "1", "1", "0", "0", "0", "0", "0", "0", "0",
		strconv.FormatUint(utime, 10), strconv.FormatUint(stime, 10), "0", "0",
		"20", "0", "1", "0", strconv.FormatUint(starttime, 10), "0",
		strconv.FormatInt(rssPages, 10),
	}
	return fmt.Sprintf("%d (%s) %s\n", pid, comm, strings.Join(fields, " "))
}

// writeProc 造一个假 /proc/<pid>/stat。
func writeProc(t *testing.T, root string, pid uint64, comm string,
	utime, stime, starttime uint64, rssPages int64,
) {
	t.Helper()
	dir := filepath.Join(root, strconv.FormatUint(pid, 10))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	line := procStatLine(pid, comm, utime, stime, starttime, rssPages)
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(line), 0o644); err != nil {
		t.Fatalf("write stat: %v", err)
	}
}

// samplesByMetric 按指标名筛出样本。
func samplesByMetric(samples []MetricSample, metric string) []MetricSample {
	out := make([]MetricSample, 0, len(samples))
	for _, s := range samples {
		if s.Metric == metric {
			out = append(out, s)
		}
	}
	return out
}

// TestProcessTopKTruncatesToTopN Top-N 截断：超过 N 个进程时只出 N 条，
// 且按值降序（同值按 pid 升序，结果确定）。
func TestProcessTopKTruncatesToTopN(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, 1, "a", 0, 0, 100, 10) // 40 KiB
	writeProc(t, root, 2, "b", 0, 0, 100, 30) // 120 KiB
	writeProc(t, root, 3, "c", 0, 0, 100, 20) // 80 KiB
	writeProc(t, root, 4, "d", 0, 0, 100, 40) // 160 KiB

	c := &processTopKCollector{procRoot: root, topN: 2, maxProcs: 100,
		lastCPU: map[string]uint64{}}
	samples := c.Collect(time.Now())
	rss := samplesByMetric(samples, MetricProcessTopRSS)
	if len(rss) != 2 {
		t.Fatalf("rss samples = %d, want 2", len(rss))
	}
	if rss[0].Value != 160 || rss[1].Value != 120 {
		t.Fatalf("rss values = %v/%v, want 160/120", rss[0].Value, rss[1].Value)
	}
	if rss[0].Tags["pid"] != "4" || rss[1].Tags["pid"] != "2" {
		t.Fatalf("rss pids = %s/%s, want 4/2", rss[0].Tags["pid"], rss[1].Tags["pid"])
	}
	if rss[0].Tags["comm"] != "d" {
		t.Fatalf("comm = %q, want d", rss[0].Tags["comm"])
	}
}

// TestProcessTopKCPUUsesDelta CPU 榜需要两次采样的差分：首轮无基准 ⇒ 无 CPU 样本；
// 第二轮按 jiffies 差分出百分比（单核口径）。
func TestProcessTopKCPUUsesDelta(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, 7, "cpu", 100, 0, 100, 10)

	c := &processTopKCollector{procRoot: root, topN: 5, maxProcs: 100,
		lastCPU: map[string]uint64{}}
	base := time.Now()
	first := c.Collect(base)
	if got := samplesByMetric(first, MetricProcessTopCPU); len(got) != 0 {
		t.Fatalf("first round cpu samples = %d, want 0 (无差分基准)", len(got))
	}
	if got := samplesByMetric(first, MetricProcessTopRSS); len(got) != 1 {
		t.Fatalf("first round rss samples = %d, want 1", len(got))
	}

	// 10 秒内累计 100 jiffies（USER_HZ=100）⇒ 单核占用 10%。
	writeProc(t, root, 7, "cpu", 200, 0, 100, 10)
	second := c.Collect(base.Add(10 * time.Second))
	cpu := samplesByMetric(second, MetricProcessTopCPU)
	if len(cpu) != 1 {
		t.Fatalf("second round cpu samples = %d, want 1", len(cpu))
	}
	if cpu[0].Value < 9.9 || cpu[0].Value > 10.1 {
		t.Fatalf("cpu pct = %v, want ~10", cpu[0].Value)
	}
	if cpu[0].Tags["pid"] != "7" {
		t.Fatalf("cpu pid = %q, want 7", cpu[0].Tags["pid"])
	}
}

// TestProcessTopKProcKeySeparatesPIDReuse pid 复用时 proc_key 必须不同，
// 否则两个进程会被混成一条时间序列。
func TestProcessTopKProcKeySeparatesPIDReuse(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, 42, "old", 0, 0, 100, 10)
	c := &processTopKCollector{procRoot: root, topN: 5, maxProcs: 100,
		lastCPU: map[string]uint64{}}
	first := samplesByMetric(c.Collect(time.Now()), MetricProcessTopRSS)
	// 同一 pid，启动时刻不同（进程已退出并被复用）。
	writeProc(t, root, 42, "new", 0, 0, 999, 10)
	second := samplesByMetric(c.Collect(time.Now()), MetricProcessTopRSS)
	if len(first) != 1 || len(second) != 1 {
		t.Fatalf("rss samples = %d/%d, want 1/1", len(first), len(second))
	}
	if first[0].Tags["proc_key"] == second[0].Tags["proc_key"] {
		t.Fatalf("proc_key 未区分 pid 复用：%s", first[0].Tags["proc_key"])
	}
	if first[0].Tags["proc_key"] != "42:100" || second[0].Tags["proc_key"] != "42:999" {
		t.Fatalf("proc_key = %s / %s, want 42:100 / 42:999",
			first[0].Tags["proc_key"], second[0].Tags["proc_key"])
	}
}

// TestProcessTopKScansAtMostMaxProcesses 扫描进程数受上限约束（防 /proc 遍历风暴）。
func TestProcessTopKScansAtMostMaxProcesses(t *testing.T) {
	root := t.TempDir()
	for pid := uint64(1); pid <= 5; pid++ {
		writeProc(t, root, pid, "p", 0, 0, 100, int64(pid))
	}
	c := &processTopKCollector{procRoot: root, topN: 10, maxProcs: 2,
		lastCPU: map[string]uint64{}}
	rss := samplesByMetric(c.Collect(time.Now()), MetricProcessTopRSS)
	if len(rss) != 2 {
		t.Fatalf("rss samples = %d, want 2 (maxProcs=2)", len(rss))
	}
}

// TestProcessTopKClampsTopN 配置的 Top-N 超上限时按硬上限夹紧（高基数控制）。
func TestProcessTopKClampsTopN(t *testing.T) {
	c := newProcessTopKCollector(config.ControlPlaneConfig{
		ProcessTopKTopN:         1000,
		ProcessTopKMaxProcesses: 10,
	})
	if c.topN != topKMaxN {
		t.Fatalf("topN = %d, want %d", c.topN, topKMaxN)
	}
	if c.maxProcs != 10 {
		t.Fatalf("maxProcs = %d, want 10", c.maxProcs)
	}
	def := newProcessTopKCollector(config.ControlPlaneConfig{})
	if def.topN != topKDefaultN || def.maxProcs != topKDefaultMaxProcs {
		t.Fatalf("defaults = %d/%d, want %d/%d",
			def.topN, def.maxProcs, topKDefaultN, topKDefaultMaxProcs)
	}
}

// TestProcessTopKNoProcRoot 没有 /proc（如开发机）时返回空，不报错。
func TestProcessTopKNoProcRoot(t *testing.T) {
	c := &processTopKCollector{procRoot: filepath.Join(t.TempDir(), "missing"),
		topN: 5, maxProcs: 10, lastCPU: map[string]uint64{}}
	if got := c.Collect(time.Now()); len(got) != 0 {
		t.Fatalf("samples = %d, want 0", len(got))
	}
}

// TestParseProcStatCommWithSpaces comm 含空格与括号时按最后一个 ')' 切分。
func TestParseProcStatCommWithSpaces(t *testing.T) {
	line := procStatLine(1234, "my app (x)", 11, 22, 333, 64)
	entry, err := parseProcStat(line)
	if err != nil {
		t.Fatalf("parseProcStat: %v", err)
	}
	if entry.pid != 1234 {
		t.Fatalf("pid = %d, want 1234", entry.pid)
	}
	if entry.comm != "my app (x)" {
		t.Fatalf("comm = %q, want %q", entry.comm, "my app (x)")
	}
	if entry.cpuJiffies != 33 {
		t.Fatalf("cpuJiffies = %d, want 33", entry.cpuJiffies)
	}
	if entry.procKey != "1234:333" {
		t.Fatalf("procKey = %q, want 1234:333", entry.procKey)
	}
	if entry.rssKB != 256 {
		t.Fatalf("rssKB = %d, want 256 (64 页 × 4 KiB)", entry.rssKB)
	}
}
