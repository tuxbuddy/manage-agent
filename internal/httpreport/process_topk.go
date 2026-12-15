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
// 按控制面已落地的 Top-K 上报契约（POST /api/v1/agents/:agent_id/topk，
// metric 必带保留前缀 topk.）送控制面，落指标面 metric_samples
// （ClickHouse 镜像 / 关系库，保留期同 METRIC_RETENTION_HOURS）。
// 排名由控制面重算——摄取侧按 value 降序截断到 K，查询侧按「同一节点 +
// 同一时间点」排名；节点侧只负责**截断与组条目**，不在节点侧固化排名，
// 避免两侧口径分裂。
//
// 为什么走 /proc 而不是 eBPF：进程级 Top-K 回答的是「谁在占资源」的资源
// 视角，/proc 只读遍历即可覆盖任意 Linux 发行版（不依赖内核探针与特权）
// ⇒ 与 ebpf-sensor 的内核事件面互补而非重叠。
//
// 为什么不上本地 Prometheus 抓取面：进程维度进 label 会让抓取面基数爆炸
// （每进程一条时间序列），且抓取面没有标签承载能力 ⇒ 进程级 Top-K 只走
// 控制台推送面。

const (
	// MetricProcessTopCPU / MetricProcessTopRSS 是进程级 Top-K 的两个指标名。
	// 前缀 topk. 是控制面的保留前缀（toptelemetry.MetricPrefix），缺了会被
	// 摄取面 400 拒收；控制面按这两个名字做 Top-K 查询。
	MetricProcessTopCPU = "topk.process.cpu_pct"
	MetricProcessTopRSS = "topk.process.rss_kb"

	// MetricProcessTopFD / MetricProcessTopThreads 是进程域 FD/线程榜
	//（manage-agent#80，process_top_k_extra_fields 开关默认关）。独立榜：
	// TopKEntry 契约三字段不变，控制面按前缀路由自动可见。
	// fd_size 口径 = /proc/<pid>/status 的 FDSize（fd 上限扩容值，非实际
	// 打开数——精确打开数要 readdir /proc/<pid>/fd，开销随 fd 数线性，
	// 立项 D1-A 判定零开销的 FDSize 先行）。
	MetricProcessTopFD      = "topk.process.fd_size"
	MetricProcessTopThreads = "topk.process.nthreads"

	// topKDefaultN 是每窗口每指标的默认 Top-N 条数；topKMaxN 是硬上限
	// （配置超出按此夹紧）——节点侧高基数控制的第一道闸；控制面摄取侧
	// 还会按 K=10 再截一刀（超出部分计 over_k），查询侧另有 top_n 上限。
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
	// fdSize / nThreads 来自 /proc/<pid>/status（#80）：
	// 仅 process_top_k_extra_fields=true 时填充，否则恒 0（零值=缺席）。
	fdSize   int64
	nThreads int64
}

// processTopKCollector 采集进程级 Top-K 快照。
//
// 差分状态（CPU 上一次的 jiffies）保存在实例内：采集器**不做并发**，
// 每轮一个实例顺序执行 ⇒ 无需加锁。
type processTopKCollector struct {
	procRoot string
	topN     int
	maxProcs int
	// extraFields 开启 FD/线程榜（#80，默认关）：scan 时顺带读 status。
	extraFields bool
	lastCPU     map[string]uint64
	lastAt      time.Time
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
		extraFields: cfg.ProcessTopKExtraFields,
		lastCPU:     map[string]uint64{},
	}
}

// Collect 采集一轮进程级 Top-K 快照，返回可直接上报的快照序列。
//
// 首次采样没有 CPU 差分基准 ⇒ 只出内存榜（CPU 榜从第二轮开始有值）。
func (c *processTopKCollector) Collect(now time.Time) []TopKSnapshot {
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
	// 永远没有差分基准、CPU 榜失真。差分键用 proc_key（pid + 启动时刻）：
	// pid 被复用后是另一个进程，不能拿旧进程的 jiffies 当它的基准。
	c.lastCPU = make(map[string]uint64, len(entries))
	for _, e := range entries {
		c.lastCPU[e.procKey] = e.cpuJiffies
	}
	c.lastAt = now

	ts := now.Unix()
	cpuEntries := c.rankEntries(entries, func(e procEntry) (float64, bool) {
		v, ok := cpu[e.procKey]
		return v, ok
	})
	rssEntries := c.rankEntries(entries, func(e procEntry) (float64, bool) {
		return float64(e.rssKB), true
	})
	out := make([]TopKSnapshot, 0, 2)
	if len(cpuEntries) > 0 {
		out = append(out, TopKSnapshot{Metric: MetricProcessTopCPU, TS: ts, Entries: cpuEntries})
	}
	if len(rssEntries) > 0 {
		out = append(out, TopKSnapshot{Metric: MetricProcessTopRSS, TS: ts, Entries: rssEntries})
	}
	// #80：FD/线程榜（开关开启时；无 CPU 差分依赖，首轮即有值）。
	// 零值=读缺席（status 缺行/读失败），跳过不进榜——0 fd/0 线程不是
	// 合法进程状态，进榜会伪造「空跑进程」。
	if c.extraFields {
		fdEntries := c.rankEntries(entries, func(e procEntry) (float64, bool) {
			if e.fdSize <= 0 {
				return 0, false
			}
			return float64(e.fdSize), true
		})
		threadEntries := c.rankEntries(entries, func(e procEntry) (float64, bool) {
			if e.nThreads <= 0 {
				return 0, false
			}
			return float64(e.nThreads), true
		})
		if len(fdEntries) > 0 {
			out = append(out, TopKSnapshot{Metric: MetricProcessTopFD, TS: ts, Entries: fdEntries})
		}
		if len(threadEntries) > 0 {
			out = append(out, TopKSnapshot{Metric: MetricProcessTopThreads, TS: ts, Entries: threadEntries})
		}
	}
	return out
}

// rankEntries 按值降序取前 Top-N 个进程，输出上报契约条目。
// 同值时按 pid 升序 ⇒ 结果确定（便于测试与人工对账）。
func (c *processTopKCollector) rankEntries(entries []procEntry,
	value func(procEntry) (float64, bool),
) []TopKEntry {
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
	out := make([]TopKEntry, 0, len(items))
	for _, item := range items {
		// 条目只带契约三字段（pid/comm/value）：维度白名单由控制面强制，
		// 节点侧不塞额外标签（塞了也会被控制面丢弃）。pid 在 Linux 上限
		// 4194304（pid_max 上限），uint32 转换安全。
		out = append(out, TopKEntry{
			PID:   uint32(item.entry.pid), //nolint:gosec // pid_max 上限内
			Comm:  item.entry.comm,
			Value: item.value,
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
		// #80：开关开启时同一遍遍历顺带读 status（fd/线程榜排序需要全量值
		// ——fd 大户与 RSS/CPU 榜可完全不相交，无法只读榜单进程；读失败
		// 进程退出竞态）字段置 0 不阻塞其余字段。
		if c.extraFields {
			if sraw, serr := os.ReadFile(filepath.Join(c.procRoot, de.Name(), "status")); serr == nil {
				entry.fdSize, entry.nThreads, _ = parseProcStatus(string(sraw))
			}
		}
		out = append(out, entry)
	}
	return out
}

// parseProcStatus 解析 /proc/<pid>/status 中 #80 需要的两行：
// `Threads:\t<n>` 与 `FDSize:\t<n>`。缺行返回该字段 0（调用方以 0=缺席处理，
// 榜单排序时跳过零值——0 线程/0 fd 不是合法进程状态，真实读到的最小值是 1）。
func parseProcStatus(raw string) (fdSize, threads int64, err error) {
	for _, line := range strings.Split(raw, "\n") {
		switch {
		case strings.HasPrefix(line, "FDSize:"):
			v, perr := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "FDSize:")), 10, 64)
			if perr != nil {
				return 0, 0, fmt.Errorf("bad FDSize: %w", perr)
			}
			fdSize = v
		case strings.HasPrefix(line, "Threads:"):
			v, perr := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "Threads:")), 10, 64)
			if perr != nil {
				return 0, 0, fmt.Errorf("bad Threads: %w", perr)
			}
			threads = v
		}
	}
	if fdSize == 0 && threads == 0 {
		return 0, 0, fmt.Errorf("no FDSize/Threads lines in status")
	}
	return fdSize, threads, nil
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
		// proc_key 只作节点侧 CPU 差分键（不进上报契约——控制面维度白名单
		// 是 pid/comm/container）：pid 复用后是另一个进程，不能沿用旧基准。
		procKey:    fmt.Sprintf("%d:%d", pid, starttime),
		cpuJiffies: utime + stime,
		rssKB:      rssPages * procPageSizeKB,
	}, nil
}
