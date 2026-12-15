package httpreport

import (
	"encoding/json"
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

// snapshotByMetric 按指标名取快照。
func snapshotByMetric(snaps []TopKSnapshot, metric string) (TopKSnapshot, bool) {
	for _, s := range snaps {
		if s.Metric == metric {
			return s, true
		}
	}
	return TopKSnapshot{}, false
}

func mustSnapshot(t *testing.T, snaps []TopKSnapshot, metric string) TopKSnapshot {
	t.Helper()
	s, ok := snapshotByMetric(snaps, metric)
	if !ok {
		t.Fatalf("missing snapshot %s (got %d snapshots)", metric, len(snaps))
	}
	return s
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
	rss := mustSnapshot(t, c.Collect(time.Now()), MetricProcessTopRSS)
	if len(rss.Entries) != 2 {
		t.Fatalf("rss entries = %d, want 2", len(rss.Entries))
	}
	if rss.Entries[0].Value != 160 || rss.Entries[1].Value != 120 {
		t.Fatalf("rss values = %v/%v, want 160/120", rss.Entries[0].Value, rss.Entries[1].Value)
	}
	if rss.Entries[0].PID != 4 || rss.Entries[1].PID != 2 {
		t.Fatalf("rss pids = %d/%d, want 4/2", rss.Entries[0].PID, rss.Entries[1].PID)
	}
	if rss.Entries[0].Comm != "d" {
		t.Fatalf("comm = %q, want d", rss.Entries[0].Comm)
	}
	if rss.TS == 0 {
		t.Fatal("snapshot ts = 0, want observation time")
	}
}

// TestProcessTopKCPUUsesDelta CPU 榜需要两次采样的差分：首轮无基准 ⇒ 无 CPU 快照；
// 第二轮按 jiffies 差分出百分比（单核口径）。
func TestProcessTopKCPUUsesDelta(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, 7, "cpu", 100, 0, 100, 10)

	c := &processTopKCollector{procRoot: root, topN: 5, maxProcs: 100,
		lastCPU: map[string]uint64{}}
	base := time.Now()
	first := c.Collect(base)
	if _, ok := snapshotByMetric(first, MetricProcessTopCPU); ok {
		t.Fatal("first round has cpu snapshot, want none (无差分基准)")
	}
	if got := mustSnapshot(t, first, MetricProcessTopRSS); len(got.Entries) != 1 {
		t.Fatalf("first round rss entries = %d, want 1", len(got.Entries))
	}

	// 10 秒内累计 100 jiffies（USER_HZ=100）⇒ 单核占用 10%。
	writeProc(t, root, 7, "cpu", 200, 0, 100, 10)
	second := c.Collect(base.Add(10 * time.Second))
	cpu := mustSnapshot(t, second, MetricProcessTopCPU)
	if len(cpu.Entries) != 1 {
		t.Fatalf("second round cpu entries = %d, want 1", len(cpu.Entries))
	}
	if cpu.Entries[0].Value < 9.9 || cpu.Entries[0].Value > 10.1 {
		t.Fatalf("cpu pct = %v, want ~10", cpu.Entries[0].Value)
	}
	if cpu.Entries[0].PID != 7 {
		t.Fatalf("cpu pid = %d, want 7", cpu.Entries[0].PID)
	}
}

// TestProcessTopKPProcKeyGuardsPIDReuse pid 复用（同 pid、不同启动时刻）时
// 差分键必须区分：新进程没有基准 ⇒ 本轮不出 CPU 值，而不是拿旧进程的
// jiffies 差分出一个荒谬的大数。
func TestProcessTopKPProcKeyGuardsPIDReuse(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, 42, "old", 100, 0, 100, 10)
	c := &processTopKCollector{procRoot: root, topN: 5, maxProcs: 100,
		lastCPU: map[string]uint64{}}
	c.Collect(time.Now())

	// 同一 pid 被复用：启动时刻不同、jiffies 陡增（若按 pid 做键会算出
	// 荒谬的 CPU 占用）。
	writeProc(t, root, 42, "new", 500000, 0, 999, 10)
	second := c.Collect(time.Now().Add(10 * time.Second))
	if _, ok := snapshotByMetric(second, MetricProcessTopCPU); ok {
		t.Fatal("pid 复用后仍出 CPU 值：差分键未区分启动时刻")
	}
	// 内存榜不受差分影响，仍然出榜。
	rss := mustSnapshot(t, second, MetricProcessTopRSS)
	if len(rss.Entries) != 1 || rss.Entries[0].Comm != "new" {
		t.Fatalf("rss entries = %+v, want 1 条 comm=new", rss.Entries)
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
	rss := mustSnapshot(t, c.Collect(time.Now()), MetricProcessTopRSS)
	if len(rss.Entries) != 2 {
		t.Fatalf("rss entries = %d, want 2 (maxProcs=2)", len(rss.Entries))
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
		t.Fatalf("snapshots = %d, want 0", len(got))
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

// TestProcessTopKContractShape 上报形态必须与控制面 toptelemetry 的快照契约
// 逐字段对齐：metric 带保留前缀 topk.、条目只有 pid/comm/value，且不夹带
// 控制面维度白名单（pid/comm/container）之外的字段。
func TestProcessTopKContractShape(t *testing.T) {
	for _, metric := range []string{MetricProcessTopCPU, MetricProcessTopRSS} {
		if !strings.HasPrefix(metric, "topk.") {
			t.Fatalf("metric %q 缺少控制面保留前缀 topk.", metric)
		}
	}

	snap := TopKSnapshot{Metric: MetricProcessTopCPU, TS: 1700000000,
		Entries: []TopKEntry{{PID: 7, Comm: "cpu", Value: 10.5}}}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"metric":"topk.process.cpu_pct","ts":1700000000,` +
		`"entries":[{"pid":7,"comm":"cpu","value":10.5}]}`
	if string(raw) != want {
		t.Fatalf("payload = %s\nwant    = %s", raw, want)
	}
	if strings.Contains(string(raw), "proc_key") || strings.Contains(string(raw), "tags") {
		t.Fatalf("payload 带了契约之外的维度字段: %s", raw)
	}
}

// writeProcStatus 给假 /proc/<pid>/ 写 status（#80）：fd/threads 任一为 -1
// 表示该行缺席（模拟内核裁剪/异常形态）。
func writeProcStatus(t *testing.T, root string, pid uint64, fdSize, threads int64) {
	t.Helper()
	dir := filepath.Join(root, strconv.FormatUint(pid, 10))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	var b strings.Builder
	b.WriteString("Name:\tproc\nUmask:\t0022\nState:\tS (sleeping)\n")
	if fdSize >= 0 {
		fmt.Fprintf(&b, "FDSize:\t%d\n", fdSize)
	}
	if threads >= 0 {
		fmt.Fprintf(&b, "Threads:\t%d\n", threads)
	}
	b.WriteString("VmPeak:\t 100 kB\n")
	if err := os.WriteFile(filepath.Join(dir, "status"), []byte(b.String()), 0o644); err != nil {
		t.Fatalf("write status: %v", err)
	}
}

// TestProcessTopKExtraFieldsDisabledByDefault 开关缺省关：行为与现状一致
// ——只有 CPU/RSS 两榜、无 fd/threads 榜（Entry 不含新字段）。
func TestProcessTopKExtraFieldsDisabledByDefault(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, 1, "a", 10, 0, 100, 100)
	writeProcStatus(t, root, 1, 1024, 8)

	c := newProcessTopKCollector(config.ControlPlaneConfig{})
	c.procRoot = root
	snaps := c.Collect(time.Unix(1700000100, 0))
	if _, ok := snapshotByMetric(snaps, MetricProcessTopFD); ok {
		t.Fatalf("fd_size snapshot must be absent when extra fields disabled")
	}
	if _, ok := snapshotByMetric(snaps, MetricProcessTopThreads); ok {
		t.Fatalf("nthreads snapshot must be absent when extra fields disabled")
	}
	if e := c.scan(); len(e) != 1 || e[0].fdSize != 0 || e[0].nThreads != 0 {
		t.Fatalf("scan must not read status when disabled: %+v", e)
	}
}

// TestProcessTopKExtraFieldsRankings 开关开：fd/threads 榜各自正确排序、
// 与 CPU/RSS 榜独立（fd 大户未必是 RSS 大户）、首轮即有值（无差分依赖）。
func TestProcessTopKExtraFieldsRankings(t *testing.T) {
	root := t.TempDir()
	// p1: RSS 大户但 fd 少单线程；p2: fd 大户多线程但 RSS 小。
	writeProc(t, root, 1, "rss-hog", 10, 0, 100, 1000)
	writeProcStatus(t, root, 1, 64, 2)
	writeProc(t, root, 2, "fd-hog", 5, 0, 200, 10)
	writeProcStatus(t, root, 2, 4096, 128)

	cfg := config.ControlPlaneConfig{EnableProcessTopK: true, ProcessTopKExtraFields: true}
	c := newProcessTopKCollector(cfg)
	c.procRoot = root
	snaps := c.Collect(time.Unix(1700000100, 0)) // 首轮：CPU 榜无值，fd/threads 榜必须有

	fd, ok := snapshotByMetric(snaps, MetricProcessTopFD)
	if !ok {
		t.Fatalf("missing fd_size snapshot on first round: %v", snaps)
	}
	if len(fd.Entries) != 2 || fd.Entries[0].PID != 2 || fd.Entries[0].Value != 4096 {
		t.Fatalf("fd ranking wrong: %+v", fd.Entries)
	}
	th, ok := snapshotByMetric(snaps, MetricProcessTopThreads)
	if !ok {
		t.Fatalf("missing nthreads snapshot: %v", snaps)
	}
	if len(th.Entries) != 2 || th.Entries[0].PID != 2 || th.Entries[0].Value != 128 {
		t.Fatalf("threads ranking wrong: %+v", th.Entries)
	}
	// fd 大户（pid2）不该挤掉 RSS 榜的顺序：rss 榜仍按 RSS 排。
	rss := mustSnapshot(t, snaps, MetricProcessTopRSS)
	if rss.Entries[0].PID != 1 {
		t.Fatalf("rss ranking wrong: %+v", rss.Entries)
	}
}

// TestProcessTopKExtraFieldsZeroSkipped status 读失败/缺行 → 字段 0 = 缺席，
// 跳过不进榜（0 fd/0 线程不是合法状态，进榜会伪造「空跑进程」）。
func TestProcessTopKExtraFieldsZeroSkipped(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, 1, "ghost", 0, 0, 1, 10) // 无 status 文件：进程退出竞态
	writeProc(t, root, 2, "real", 0, 0, 1, 10)
	writeProcStatus(t, root, 2, 128, 4)

	cfg := config.ControlPlaneConfig{EnableProcessTopK: true, ProcessTopKExtraFields: true}
	c := newProcessTopKCollector(cfg)
	c.procRoot = root
	snaps := c.Collect(time.Unix(1700000100, 0))
	fd := mustSnapshot(t, snaps, MetricProcessTopFD)
	if len(fd.Entries) != 1 || fd.Entries[0].PID != 2 {
		t.Fatalf("ghost process must be skipped from fd ranking: %+v", fd.Entries)
	}
	th := mustSnapshot(t, snaps, MetricProcessTopThreads)
	if len(th.Entries) != 1 || th.Entries[0].PID != 2 {
		t.Fatalf("ghost process must be skipped from threads ranking: %+v", th.Entries)
	}
}

// TestParseProcStatusMissingLines status 缺 FDSize/Threads 行 → 显式错误
// （调用方置 0）；字段值脏数据同样报错不猜。
func TestParseProcStatusMissingLines(t *testing.T) {
	if _, _, err := parseProcStatus("Name:\tx\nVmPeak:\t 1 kB\n"); err == nil {
		t.Fatalf("expected error when both lines missing")
	}
	if _, _, err := parseProcStatus("FDSize:\tnotanumber\nThreads:\t3\n"); err == nil {
		t.Fatalf("expected error on malformed FDSize")
	}
	fd, th, err := parseProcStatus("FDSize:\t1024\nThreads:\t8\n")
	if err != nil || fd != 1024 || th != 8 {
		t.Fatalf("parse happy path: fd=%d th=%d err=%v", fd, th, err)
	}
}
