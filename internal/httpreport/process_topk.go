package httpreport

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// 进程级 Top-K 快照（Epic#12 §1「进程级 Top-K」，manage-service#54）。
//
// 口径：每个采集窗口按「CPU 占用百分比」与「常驻内存」各取 Top-N 个进程，
// 作为普通指标样本经既有 metrics 上报链路送控制面（落 ClickHouse / 关系库）。
// 排名由控制面按「同一节点 + 同一时间点」重算（manage-service 的 TopK 查询），
// 节点侧只负责**截断与打标签**——不在节点侧固化排名，避免两侧口径分裂。
//
// 为什么走 /proc 而不是 eBPF：进程级 Top-K 回答的是「谁在占资源」的资源
// 视角，/proc 只读遍历即可覆盖任意 Linux 发行版（不依赖内核探针与特权）
// ⇒ 与 ebpf-sensor 的内核事件面互补而非重叠。
//
// 为什么不上本地 Prometheus 抓取面：进程维度进 label 会让抓取面基数爆炸
// （每进程一条时间序列），且抓取面没有标签承载能力 ⇒ 进程级 Top-K 只走
// 控制台推送面（enable_metrics 通道）。

const (
	// MetricProcessTopCPU / MetricProcessTopRSS 是进程级 Top-K 的两个指标名。
	// 控制面按这两个名字做 Top-K 查询（manage-service internal/app/metric）。
	MetricProcessTopCPU = "process_top_cpu_pct"
	MetricProcessTopRSS = "process_top_rss_kb"

	// topKDefaultN 是每窗口每指标的默认 Top-N 条数；topKMaxN 是硬上限
	// （配置超出按此夹紧）——高基数控制的最后一道闸。
	topKDefaultN = 10
	topKMaxN     = 50
	// topKDefaultMaxProcs 是单次扫描的 /proc 进程数上限（防 /proc 遍历风暴）。
	topKDefaultMaxProcs = 4096
	// procUserHZ 是 /proc 里 CPU 时间的滴答频率（Linux USER_HZ 恒为 100）。
	procUserHZ = 100
	// procPageSizeKB 是 /proc/<pid>/stat 里 rss 的单位换算（页 → KiB）。
	procPageSizeKB = 4
)

// procEntry 是 /proc/<pid>/stat 解析出的进程快照。
type procEntry struct {
	pid        uint64
	comm       string
	procKey    string
	cpuJiffies uint64
	rssKB      int64
}

// processTopKCollector 采集进程级 Top-K 快照。
//
// 差分状态（CPU 上一次的 jiffies）保存在实例内：采集器**不做并发**，
// 每轮一个实例顺序执行 ⇒ 无需加锁；抓取面（NewHostSource）不复用本采集器
// （抓取面无标签承载能力，见文件头注释）。
type processTopKCollector struct {
	procRoot string
	topN     int
	maxProcs int
	lastCPU  map[string]uint64
	lastAt   time.Time
}

// newProcessTopKCollector 按配置构造采集器（配置越界按硬上限夹紧）。
func newProcessTopKCollector(cfg config.ControlPlaneConfig) *processTopKCollector {
	topN := cfg.ProcessTopKTopN
	if topN <= 0 {
		topN = topKDefaultN
	}
	if topN > topKMaxN {
		topN = topKMaxN
	}
	maxProcs := cfg.ProcessTopKMaxProcesses
	if maxProcs <= 0 {
		maxProcs = topKDefaultMaxProcs
	}
	return &processTopKCollector{
		procRoot: "/proc", topN: topN, maxProcs: maxProcs,
		lastCPU: map[string]uint64{},
	}
}

// Collect 采集一轮进程级 Top-K 快照，返回普通指标样本。
//
// 首次采样没有 CPU 差分基准 ⇒ 只出内存榜（CPU 榜从第二轮开始有值）。
func (c *processTopKCollector) Collect(now time.Time) []MetricSample {
	entries := c.scan()
	if len(entries) == 0 {
		return nil
	}
	elapsed := now.Sub(c.lastAt).Seconds()
	cpu := map[string]float64{}
	if elapsed > 0 && len(c.lastCPU) > 0 {
		for _, e := range entries {
			prev, ok := c.lastCPU[e.procKey]
			if !ok || e.cpuJiffies < prev {
				continue
			}
			delta := e.cpuJiffies - prev
			if delta == 0 {
				continue
			}
			// 单核百分比：100% = 一个核跑满（与 top 约定一致）。
			cpu[e.procKey] = float64(delta) / elapsed / procUserHZ * 100
		}
	}
	// 更新差分基准：记录**全部**进程（不只是进榜的），否则未进榜进程会
	// 永远没有差分基准、CPU 榜失真。
	c.lastCPU = make(map[string]uint64, len(entries))
	for _, e := range entries {
		c.lastCPU[e.procKey] = e.cpuJiffies
	}
	c.lastAt = now

	ts := now.Unix()
	out := make([]MetricSample, 0, c.topN*2)
	out = append(out, c.rankSamples(entries, func(e procEntry) (float64, bool) {
		v, ok := cpu[e.procKey]
		return v, ok
	}, MetricProcessTopCPU, ts)...)
	out = append(out, c.rankSamples(entries, func(e procEntry) (float64, bool) {
		return float64(e.rssKB), true
	}, MetricProcessTopRSS, ts)...)
	return out
}

// rankSamples 按值降序取前 Top-N 个进程，输出指标样本。
// 同值时按 pid 升序 ⇒ 结果确定（便于测试与人工对账）。
func (c *processTopKCollector) rankSamples(entries []procEntry,
	value func(procEntry) (float64, bool), metric string, ts int64,
) []MetricSample {
	type ranked struct {
		entry procEntry
		value float64
	}
	items := make([]ranked, 0, len(entries))
	for _, e := range entries {
		v, ok := value(e)
		if !ok {
			continue
		}
		items = append(items, ranked{entry: e, value: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].value != items[j].value {
			return items[i].value > items[j].value
		}
		return items[i].entry.pid < items[j].entry.pid
	})
	if len(items) > c.topN {
		items = items[:c.topN]
	}
	out := make([]MetricSample, 0, len(items))
	for _, item := range items {
		out = append(out, MetricSample{
			Metric: metric, Value: item.value, TS: ts,
			Tags: map[string]string{
				"pid":      strconv.FormatUint(item.entry.pid, 10),
				"comm":     item.entry.comm,
				"proc_key": item.entry.procKey,
			},
		})
	}
	return out
}

// scan 遍历 procRoot 读取进程快照（受 maxProcs 上限约束）。
func (c *processTopKCollector) scan() []procEntry {
	dirEntries, err := os.ReadDir(c.procRoot)
	if err != nil {
		return nil
	}
	out := make([]procEntry, 0, 64)
	for _, de := range dirEntries {
		if !de.IsDir() {
			continue
		}
		if _, err := strconv.ParseUint(de.Name(), 10, 64); err != nil {
			continue
		}
		if len(out) >= c.maxProcs {
			break
		}
		raw, err := os.ReadFile(filepath.Join(c.procRoot, de.Name(), "stat"))
		if err != nil {
			continue
		}
		entry, err := parseProcStat(string(raw))
		if err != nil {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// parseProcStat 解析 /proc/<pid>/stat。
//
// comm 可能含空格与括号 ⇒ 以最后一个 ')' 切分；字段序号按 proc(5)：
// pid=1 comm=2 state=3 … utime=14 stime=15 starttime=22 rss=24。
// rss 单位是页（4 KiB）。
func parseProcStat(raw string) (procEntry, error) {
	open := strings.IndexByte(raw, '(')
	closeIdx := strings.LastIndexByte(raw, ')')
	if open < 0 || closeIdx < 0 || closeIdx < open {
		return procEntry{}, fmt.Errorf("malformed proc stat")
	}
	pidFields := strings.Fields(raw[:open])
	if len(pidFields) == 0 {
		return procEntry{}, fmt.Errorf("proc stat without pid")
	}
	pid, err := strconv.ParseUint(pidFields[0], 10, 64)
	if err != nil {
		return procEntry{}, fmt.Errorf("bad pid: %w", err)
	}
	comm := raw[open+1 : closeIdx]
	fields := strings.Fields(raw[closeIdx+1:])
	// fields[0] = state（第 3 字段）⇒ utime=11 stime=12 starttime=19 rss=21。
	if len(fields) < 22 {
		return procEntry{}, fmt.Errorf("short proc stat: %d fields", len(fields))
	}
	utime, err := strconv.ParseUint(fields[11], 10, 64)
	if err != nil {
		return procEntry{}, fmt.Errorf("bad utime: %w", err)
	}
	stime, err := strconv.ParseUint(fields[12], 10, 64)
	if err != nil {
		return procEntry{}, fmt.Errorf("bad stime: %w", err)
	}
	starttime, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return procEntry{}, fmt.Errorf("bad starttime: %w", err)
	}
	rssPages, err := strconv.ParseInt(fields[21], 10, 64)
	if err != nil {
		return procEntry{}, fmt.Errorf("bad rss: %w", err)
	}
	return procEntry{
		pid: pid, comm: comm,
		// proc_key 用 pid + 进程启动时刻 ⇒ pid 复用不会把两个进程混成一条序列。
		procKey:    fmt.Sprintf("%d:%d", pid, starttime),
		cpuJiffies: utime + stime,
		rssKB:      rssPages * procPageSizeKB,
	}, nil
}
