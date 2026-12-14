package container

import (
	"fmt"
	"runtime"
	"sort"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/task"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// 容器指标名字典（manage-agent#69：命名对齐华佗「容器指标插 container_
// 段」口径；测试按本字典锁定发射名集合——新增指标必须先登记）。
const (
	MetricCPUUsage      = "container_cpu_usage"      // 窗口 CPU 占用（%，按配额归一，[0,100]）
	MetricCPUThrottled  = "container_cpu_throttled"  // 窗口节流占比（%，Δnr_throttled/Δnr_periods）
	MetricMemUsed       = "container_mem_used"       // 当前内存用量（字节，gauge）
	MetricMemLimit      = "container_mem_limit"      // 内存上限（字节，gauge；无限/未知不发）
	MetricRxBytes       = "container_rx_bytes"       // netns 窗口接收字节
	MetricTxBytes       = "container_tx_bytes"       // netns 窗口发送字节
	MetricRxDropped     = "container_rx_dropped"     // netns 窗口接收丢包
	MetricTxDropped     = "container_tx_dropped"     // netns 窗口发送丢包
	MetricSeriesDropped = "container_series_dropped" // 被基数上限截断的候选单元数
)

// MetricDictionary 是容器指标名字典（测试锁定集合，防止指标面悄悄漂移）。
var MetricDictionary = []string{
	MetricCPUUsage,
	MetricCPUThrottled,
	MetricMemUsed,
	MetricMemLimit,
	MetricRxBytes,
	MetricTxBytes,
	MetricRxDropped,
	MetricTxDropped,
	MetricSeriesDropped,
}

// Options 是采集器配置（零值字段在 newTask 里补默认）。
type Options struct {
	// BaseDir cgroup 挂载根（生产 /sys/fs/cgroup；单测注入 fixture 树）。
	BaseDir string
	// ProcRoot procfs 根（生产 /proc；单测注入 fixture proc 树）。
	ProcRoot string
	// MaxGroups 单轮扫描的目录上限（全部根共享预算）。
	MaxGroups int
	// MaxDepth 扫描深度上限（根为 0）。
	MaxDepth int
	// TopK 每族（cpu/mem/net）发射的容器 Top-K 上限。
	TopK int
	// MaxIfaces 每容器发射的网络接口上限。
	MaxIfaces int
	// NumCPU 无配额容器的归一化核数（0 → runtime.NumCPU）。
	NumCPU int
}

// cpuBaseline 是上一轮的 CPU 计数快照（按 rel 索引；容器重建 → 新 rel
// → 重新建基线，与华佗「容器重建后累计值重新开始」同语义）。
type cpuBaseline struct {
	UsageUSec   uint64
	Periods     uint64
	Throttled   uint64
	HasUsage    bool
	HasThrottle bool
}

// netBaseline 是上一轮的接口计数快照（key = rel|iface）。
type netBaseline struct {
	RxBytes   uint64
	TxBytes   uint64
	RxDropped uint64
	TxDropped uint64
}

// MetricsTask 是容器维度指标采集任务（cpu/memory 走 cgroup fs、net 走
// 逐 netns 的 /proc/<pid>/net/dev）。
//
// 基数控制（issue #69 判据，全部强制）：
//   - 有界扫描：目录 ≤ MaxGroups、深度 ≤ MaxDepth；
//   - 每族 Top-K：cpu/mem/net 各按窗口贡献降序截断到 TopK；
//   - 每容器接口上限：net 族每容器 ≤ MaxIfaces 个接口；
//   - 序列形状有界：每容器每族的指标名固定（见 MetricDictionary），
//     累计计数一律不发射（只发窗口增量与瞬时量，容器重建不产生断点）；
//   - 截断量以 container_series_dropped 显式上报（丢弃可观测）。
type MetricsTask struct {
	task.BaseTask
	opts    Options
	cpuPrev map[string]cpuBaseline
	netPrev map[string]netBaseline
	lastAt  time.Time // 上一轮采样时刻（窗口增量的分母；零值 = 首轮）
}

// NewMetricsTask 按配置构造任务（Interval <= 0 时 manager 不会注册）。
func NewMetricsTask(cfg *config.AppConfig) *MetricsTask {
	return newTask(Options{
		MaxGroups: cfg.Container.MaxGroups,
		MaxDepth:  cfg.Container.MaxDepth,
		TopK:      cfg.Container.TopK,
		MaxIfaces: cfg.Container.MaxIfaces,
	}, cfg.Container.Interval)
}

// newTask 补默认并构造（测试注入 Options）。
func newTask(opts Options, interval int) *MetricsTask {
	if opts.BaseDir == "" {
		opts.BaseDir = "/sys/fs/cgroup"
	}
	if opts.ProcRoot == "" {
		opts.ProcRoot = "/proc"
	}
	if opts.MaxGroups <= 0 {
		opts.MaxGroups = DefaultMaxGroups
	}
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = DefaultMaxDepth
	}
	if opts.TopK <= 0 {
		opts.TopK = DefaultTopK
	}
	if opts.MaxIfaces <= 0 {
		opts.MaxIfaces = DefaultMaxIfaces
	}
	if opts.NumCPU <= 0 {
		opts.NumCPU = runtime.NumCPU()
	}
	return &MetricsTask{
		BaseTask: task.BaseTask{
			Name:     "container_metrics",
			Interval: interval,
		},
		opts:    opts,
		cpuPrev: map[string]cpuBaseline{},
		netPrev: map[string]netBaseline{},
	}
}

// satDiff 计数器增量：回绕/重置（cur < last）按 0 处理，绝不产生下溢
// 的巨大假值（与 os-monitor cpu usage / collector/cgroup 同口径）。
func satDiff(cur, last uint64) uint64 {
	if cur < last {
		return 0
	}
	return cur - last
}

func fptr(v float64) *float64 { return &v }

// tagsOf 把归属转成指标标签（缺席字段省略，不猜；容器标签命名对齐
// 华佗 6 标签中 cgroup 可诚实提供的子集 + eBPF 事件面的 pod_uid）。
func tagsOf(a Attribution) map[string]string {
	tags := map[string]string{"container_id": a.ContainerID}
	if a.PodUID != "" {
		tags["pod_uid"] = a.PodUID
	}
	if a.QoS != "" {
		tags["container_qos"] = a.QoS
	}
	if a.Runtime != "" {
		tags["container_runtime"] = a.Runtime
	}
	return tags
}

// DoCollect 采集一轮容器维度指标。
//
// 首轮（无窗口基线）：mem 瞬时量照常发射，cpu/net 只建基线不发射
// （累计值绝不冒充窗口值）；源不可用/未发现容器 → 返回错误，由 manager
// 跳过（容器行缺席不影响宿主行）。
func (t *MetricsTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	res := t.scan()
	if len(res.entries) == 0 {
		return nil, fmt.Errorf("未发现容器 cgroup（非容器环境或全部归属失败）")
	}

	tsNs := uint64(ts.UnixNano())
	firstRun := t.lastAt.IsZero()
	var elapsedUS float64
	if !firstRun {
		d := ts.Sub(t.lastAt)
		if d <= 0 {
			firstRun = true // 时钟异常：退回基线语义，绝不除零
		} else {
			elapsedUS = float64(d.Nanoseconds()) / 1000
		}
	}

	var metrics []*agent.Metric
	dropped := 0

	// ---- memory 族（gauge，无需窗口基线）----
	memCands := make([]struct {
		e    *entry
		used uint64
	}, 0, len(res.entries))
	for _, e := range res.entries {
		if e.mem != nil && e.mem.HasUsed {
			memCands = append(memCands, struct {
				e    *entry
				used uint64
			}{e, e.mem.Used})
		}
	}
	sort.SliceStable(memCands, func(i, j int) bool {
		if memCands[i].used != memCands[j].used {
			return memCands[i].used > memCands[j].used
		}
		return memCands[i].e.rel < memCands[j].e.rel
	})
	if len(memCands) > t.opts.TopK {
		dropped += len(memCands) - t.opts.TopK
		memCands = memCands[:t.opts.TopK]
	}
	for _, c := range memCands {
		metrics = append(metrics, &agent.Metric{
			Name:     MetricMemUsed,
			NumValue: fptr(float64(c.used)),
			TsNs:     tsNs,
			Tags:     tagsOf(c.e.attr),
		})
		if c.e.mem.HasLimit {
			metrics = append(metrics, &agent.Metric{
				Name:     MetricMemLimit,
				NumValue: fptr(float64(c.e.mem.Limit)),
				TsNs:     tsNs,
				Tags:     tagsOf(c.e.attr),
			})
		}
	}

	// ---- cpu 族（窗口增量，需要基线）----
	nextCPU := map[string]cpuBaseline{}
	for _, e := range res.entries {
		if e.cpu == nil || (!e.cpu.HasUsage && !e.cpu.HasThrottle) {
			continue
		}
		nextCPU[e.rel] = cpuBaseline{
			UsageUSec:   e.cpu.UsageUSec,
			Periods:     e.cpu.Periods,
			Throttled:   e.cpu.Throttled,
			HasUsage:    e.cpu.HasUsage,
			HasThrottle: e.cpu.HasThrottle,
		}
	}
	if !firstRun {
		type cpuCand struct {
			e           *entry
			dUsage      uint64
			pct         float64
			throttlePct float64
			hasThrottle bool
		}
		cands := make([]cpuCand, 0, len(res.entries))
		for _, e := range res.entries {
			if e.cpu == nil || !e.cpu.HasUsage {
				continue // 无累计时间：不发 cpu_usage（不伪造）
			}
			prev, ok := t.cpuPrev[e.rel]
			if !ok || !prev.HasUsage {
				continue // 新出现的容器：并入基线，下一轮才有增量
			}
			dUsage := satDiff(e.cpu.UsageUSec, prev.UsageUSec)
			cores := e.cpu.Cores
			if cores <= 0 {
				cores = float64(t.opts.NumCPU) // 无配额：按整机核数归一
			}
			pct := float64(dUsage) / elapsedUS / cores * 100
			if pct > 100 {
				pct = 100 // 归一化口径 [0,100]（华佗 cpu_util 同界）
			}
			c := cpuCand{e: e, dUsage: dUsage, pct: pct}
			if e.cpu.HasThrottle && prev.HasThrottle {
				dPeriods := satDiff(e.cpu.Periods, prev.Periods)
				if dPeriods > 0 {
					c.hasThrottle = true
					c.throttlePct = float64(satDiff(e.cpu.Throttled, prev.Throttled)) /
						float64(dPeriods) * 100
				}
			}
			cands = append(cands, c)
		}
		sort.SliceStable(cands, func(i, j int) bool {
			if cands[i].dUsage != cands[j].dUsage {
				return cands[i].dUsage > cands[j].dUsage
			}
			return cands[i].e.rel < cands[j].e.rel
		})
		if len(cands) > t.opts.TopK {
			dropped += len(cands) - t.opts.TopK
			cands = cands[:t.opts.TopK]
		}
		for _, c := range cands {
			metrics = append(metrics, &agent.Metric{
				Name:     MetricCPUUsage,
				NumValue: fptr(c.pct),
				TsNs:     tsNs,
				Tags:     tagsOf(c.e.attr),
			})
			if c.hasThrottle {
				metrics = append(metrics, &agent.Metric{
					Name:     MetricCPUThrottled,
					NumValue: fptr(c.throttlePct),
					TsNs:     tsNs,
					Tags:     tagsOf(c.e.attr),
				})
			}
		}
	}

	// ---- net 族（逐 netns：cgroup 目录 → pid → /proc/<pid>/net/dev）----
	nextNet := map[string]netBaseline{}
	type ifaceDelta struct {
		name  string
		delta uint64
		cur   netCounters
	}
	type netCand struct {
		e     *entry
		total uint64
		ifs   []ifaceDelta
	}
	netCands := make([]netCand, 0, len(res.entries))
	for _, e := range res.entries {
		if e.procDir == "" {
			continue
		}
		pid, ok := firstPID(e.procDir)
		if !ok {
			continue // 容器无可见进程（或 pid ns 不可见）：本轮不出网络行
		}
		counters := readNetDev(t.opts.ProcRoot, pid)
		if len(counters) == 0 {
			continue
		}
		c := netCand{e: e}
		for name, cur := range counters {
			key := e.rel + "|" + name
			nextNet[key] = netBaseline{
				RxBytes: cur.RxBytes, TxBytes: cur.TxBytes,
				RxDropped: cur.RxDropped, TxDropped: cur.TxDropped,
			}
			if firstRun {
				continue
			}
			prev, ok := t.netPrev[key]
			if !ok {
				continue // 新接口：并入基线，下一轮才有增量
			}
			delta := satDiff(cur.RxBytes, prev.RxBytes) +
				satDiff(cur.TxBytes, prev.TxBytes) +
				satDiff(cur.RxDropped, prev.RxDropped) +
				satDiff(cur.TxDropped, prev.TxDropped)
			c.total += delta
			c.ifs = append(c.ifs, ifaceDelta{name: name, delta: delta, cur: cur})
		}
		if !firstRun && len(c.ifs) > 0 {
			netCands = append(netCands, c)
		}
	}
	if !firstRun {
		sort.SliceStable(netCands, func(i, j int) bool {
			if netCands[i].total != netCands[j].total {
				return netCands[i].total > netCands[j].total
			}
			return netCands[i].e.rel < netCands[j].e.rel
		})
		if len(netCands) > t.opts.TopK {
			dropped += len(netCands) - t.opts.TopK
			netCands = netCands[:t.opts.TopK]
		}
		for _, c := range netCands {
			// 每容器接口上限：按窗口流量降序截断（lo 等零流量接口自然靠后）。
			sort.SliceStable(c.ifs, func(i, j int) bool {
				if c.ifs[i].delta != c.ifs[j].delta {
					return c.ifs[i].delta > c.ifs[j].delta
				}
				return c.ifs[i].name < c.ifs[j].name
			})
			if len(c.ifs) > t.opts.MaxIfaces {
				dropped += len(c.ifs) - t.opts.MaxIfaces
				c.ifs = c.ifs[:t.opts.MaxIfaces]
			}
			for _, iface := range c.ifs {
				prev := t.netPrev[c.e.rel+"|"+iface.name]
				base := tagsOf(c.e.attr)
				base["name"] = iface.name // 与宿主 netflow 的接口标签同键
				add := func(name string, v uint64) {
					metrics = append(metrics, &agent.Metric{
						Name: name, NumValue: fptr(float64(v)),
						TsNs: tsNs, Tags: base,
					})
				}
				add(MetricRxBytes, satDiff(iface.cur.RxBytes, prev.RxBytes))
				add(MetricTxBytes, satDiff(iface.cur.TxBytes, prev.TxBytes))
				add(MetricRxDropped, satDiff(iface.cur.RxDropped, prev.RxDropped))
				add(MetricTxDropped, satDiff(iface.cur.TxDropped, prev.TxDropped))
			}
		}
	}

	// 基线整体滚动到本轮快照（消失的容器/接口自然淘汰，基线有界）。
	t.cpuPrev = nextCPU
	t.netPrev = nextNet
	t.lastAt = ts

	// 截断量显式上报（0 也发：宿主行恒在，便于告警「无截断」的基线）。
	metrics = append(metrics, &agent.Metric{
		Name:     MetricSeriesDropped,
		NumValue: fptr(float64(dropped)),
		TsNs:     tsNs,
	})
	return metrics, nil
}
