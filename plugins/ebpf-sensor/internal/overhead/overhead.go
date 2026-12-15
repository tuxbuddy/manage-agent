// Package overhead 实现 ebpf-sensor 的探针开销自观测（manage-agent#83，
// 补 #14 未落地项）：周期采集并输出本地记录 record=sensor.overhead。
//
// 采集内容（默认关闭，-overhead-interval > 0 显式开启）：
//   - 逐探针逐 BPF program：BPF_OBJ_GET_INFO_BY_FD（cilium/ebpf Program.Stats
//     即 bpf_prog_info 的 run_time_ns + run_cnt）；窗口差分得占用 CPU 时间。
//     内核不支持 run_time_ns（<5.8）或 bpf stats 未开启时字段缺席 + 结构化
//     reason，绝不伪造 0。
//   - 进程级：/proc/self/status VmRSS 与 /proc/self/stat utime/stime（与 #52
//     常驻开销判据同口径：USER_HZ=100，单核百分比）。
//   - map 级：逐 map 实际 memlock bytes（bpf_map_info/fdinfo，MapInfo.Memlock）
//     对照 budget 估算（#14 预留）与全局预算余量。
//
// 输出为单条本地记录（record=sensor.overhead），内含结构化明细 + 有界
// 指标数组（labels 只用探针名，探针名是注册表固定枚举）。默认关闭时不
// 启动采样循环、不调用任何 bpf info 系统调用（零增量开销）。
package overhead

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"

	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/budget"
)

const (
	// RecordName 是本地记录名。
	RecordName = "sensor.overhead"
	// DefaultInterval 是默认采样间隔（0 = 关闭，显式开启）。
	DefaultInterval time.Duration = 0
	// userHZ 是 /proc/<pid>/stat utime/stime 的时钟 tick 频率（Linux USER_HZ
	// 对 procfs 恒为 100，与 #52 压测脚本 getconf CLK_TCK 口径一致）。
	userHZ = 100
)

// 本地指标名（见 docs/metrics-help.csv group=ebpf_sensor；字典漂移门锁定）。
const (
	MetricRSSBytes                = "sensor_overhead_rss_bytes"
	MetricCPUUtilPercent          = "sensor_overhead_cpu_util_percent"
	MetricProgRunTimeNs           = "sensor_overhead_prog_run_time_ns"
	MetricProgRunCnt              = "sensor_overhead_prog_run_cnt"
	MetricMapActualBytes          = "sensor_overhead_map_actual_bytes"
	MetricMapEstimateBytes        = "sensor_overhead_map_estimate_bytes"
	MetricMapBudgetRemainingBytes = "sensor_overhead_map_budget_remaining_bytes"
)

// MetricDictionary 是开销记录可能产出的指标名全集（字典漂移门按此与
// docs/metrics-help.csv 双向对账）。
var MetricDictionary = []string{
	MetricRSSBytes,
	MetricCPUUtilPercent,
	MetricProgRunTimeNs,
	MetricProgRunCnt,
	MetricMapActualBytes,
	MetricMapEstimateBytes,
	MetricMapBudgetRemainingBytes,
}

// Emitter 是记录发射窄接口（internal/emit.Emitter 满足）。
type Emitter interface {
	EmitSensorRecord(name string, fields map[string]any) error
}

// WalkFunc 是探针资源遍历函数（visit 逐对象回调）。
type WalkFunc func(visit func(kind, name string, prog *ebpf.Program, m *ebpf.Map))

// Target 是一个探针的开销采样目标。
type Target struct {
	Name string
	// Walk 遍历该探针当前加载的 BPF 程序/map（持探针锁的只读快照）；
	// 无 BPF 资源的探针（如 profile_oncpu）可为 nil。
	Walk WalkFunc
	// MapEstimates 是逐 map 的预算估算（字节，来自 CollectionSpec 的
	// budget.EstimateMap）；可选，缺失时逐 map 估算字段缺席。
	MapEstimates map[string]int64
}

// ProgStat 是单个 BPF 程序的运行统计（BPF_OBJ_GET_INFO_BY_FD）。
type ProgStat struct {
	RunTimeNs uint64
	RunCnt    uint64
}

// MapStat 是单个 BPF map 的实际内存占用（memlock bytes）。
type MapStat struct {
	MemlockBytes uint64
	MemlockOK    bool
}

// 以下钩子在测试中可替换（生产走真实系统调用 / /proc）。
var (
	readStatusFile = func() ([]byte, error) { return os.ReadFile("/proc/self/status") }
	readStatFile   = func() ([]byte, error) { return os.ReadFile("/proc/self/stat") }
	nowFn          = time.Now
	queryProgStats = func(p *ebpf.Program) (ProgStat, error) {
		st, err := p.Stats()
		if err != nil {
			return ProgStat{}, err
		}
		return ProgStat{RunTimeNs: uint64(st.Runtime), RunCnt: st.RunCount}, nil
	}
	queryMapStat = func(m *ebpf.Map) (MapStat, error) {
		mi, err := m.Info()
		if err != nil {
			return MapStat{}, err
		}
		v, ok := mi.Memlock()
		return MapStat{MemlockBytes: v, MemlockOK: ok}, nil
	}
)

// ---- /proc 解析（纯函数，fixture 测试） ----

// parseProcStatus 从 /proc/self/status 文本解析 VmRSS（字节）。
func parseProcStatus(data []byte) (rssBytes uint64, ok bool, reason string) {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "VmRSS:"))
		if len(fields) == 0 {
			return 0, false, "VmRSS line has no value"
		}
		v, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return 0, false, "VmRSS value is not numeric: " + fields[0]
		}
		// 标准单位 kB（1024 字节）；无单位时按 kB 口径。
		return v * 1024, true, ""
	}
	return 0, false, "VmRSS field absent in /proc/self/status"
}

// parseProcStat 从 /proc/self/stat 解析 utime/stime（时钟 tick，字段 14/15）。
// comm 字段（第 2 字段）可含空格与括号，必须从最后一个 ')' 之后切分。
func parseProcStat(data []byte) (utime, stime uint64, err error) {
	s := string(data)
	closeIdx := strings.LastIndexByte(s, ')')
	if closeIdx < 0 || closeIdx+2 > len(s) {
		return 0, 0, fmt.Errorf("proc stat: missing comm terminator")
	}
	rest := strings.Fields(s[closeIdx+1:])
	// rest[0] 是第 3 字段 state；utime=14、stime=15 → 下标 11、12。
	if len(rest) < 13 {
		return 0, 0, fmt.Errorf("proc stat: too few fields after comm (%d)", len(rest))
	}
	utime, err = strconv.ParseUint(rest[11], 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("proc stat: utime: %w", err)
	}
	stime, err = strconv.ParseUint(rest[12], 10, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("proc stat: stime: %w", err)
	}
	return utime, stime, nil
}

// procObs 是一次进程级采样（缺失字段用 reason 表达，绝不伪造 0）。
type procObs struct {
	RSSBytes   *uint64
	RSSReason  string
	UtimeTicks *uint64
	StimeTicks *uint64
	CPUReason  string
}

func readProcObs() procObs {
	var out procObs
	if b, err := readStatusFile(); err != nil {
		out.RSSReason = "read /proc/self/status: " + err.Error()
	} else if v, ok, reason := parseProcStatus(b); ok {
		out.RSSBytes = &v
	} else {
		out.RSSReason = reason
	}
	if b, err := readStatFile(); err != nil {
		out.CPUReason = "read /proc/self/stat: " + err.Error()
	} else if u, s, err := parseProcStat(b); err == nil {
		out.UtimeTicks = &u
		out.StimeTicks = &s
	} else {
		out.CPUReason = err.Error()
	}
	return out
}

// ---- BPF 程序/map 观测 ----

type bpfStatsState struct {
	Available bool
	Enabled   bool
	Source    string
	Reason    string
	closer    interface{ Close() error }
}

// detectBPFStats 尝试开启/探测 bpf 程序运行统计：
//  1. BPF_ENABLE_STATS（内核 ≥5.8；fd 打开期间全局启用 run_time_ns/run_cnt，
//     关闭即还原）——显式开启开销观测时启用，避免 sysctl 默认 0 时字段
//     恒 0 被误读；
//  2. 失败则退回读 /proc/sys/kernel/bpf_stats_enabled：
//     - "1" → 已由系统开启，字段可用；
//     - "0" → 字段存在但未采集 → 缺席 + bpf_stats_disabled reason；
//     - 不可读 → 老内核（<5.8）或无权限 → 缺席 + 结构化 reason。
func detectBPFStats() *bpfStatsState {
	closer, err := enableStatsFn()
	if err == nil {
		return &bpfStatsState{
			Available: true,
			Enabled:   true,
			Source:    "BPF_ENABLE_STATS",
			closer:    closer,
		}
	}
	val, serr := readSysctlFn()
	switch {
	case serr == nil && strings.TrimSpace(val) == "1":
		return &bpfStatsState{
			Available: true,
			Enabled:   true,
			Source:    "sysctl kernel.bpf_stats_enabled=1",
		}
	case serr == nil:
		return &bpfStatsState{
			Available: false,
			Enabled:   false,
			Source:    "sysctl kernel.bpf_stats_enabled=0",
			Reason:    fmt.Sprintf("bpf_stats_disabled: kernel.bpf_stats_enabled=0 and BPF_ENABLE_STATS failed: %v", err),
		}
	default:
		return &bpfStatsState{
			Available: false,
			Enabled:   false,
			Source:    "unsupported",
			Reason: fmt.Sprintf("run_time_ns/run_cnt unavailable: BPF_ENABLE_STATS failed (%v) and /proc/sys/kernel/bpf_stats_enabled unreadable (%v); requires Linux >= 5.8",
				err, serr),
		}
	}
}

func (s *bpfStatsState) close() {
	if s != nil && s.closer != nil {
		_ = s.closer.Close()
		s.closer = nil
	}
}

func (s *bpfStatsState) record() map[string]any {
	m := map[string]any{
		"available": s.Available,
		"enabled":   s.Enabled,
		"source":    s.Source,
	}
	if s.Reason != "" {
		m["reason"] = s.Reason
	}
	return m
}

type progObs struct {
	Name      string
	RunTimeNs *uint64
	RunCnt    *uint64
	Reason    string
}

type mapObs struct {
	Name         string
	MemlockBytes *uint64
	Reason       string
}

type probeObs struct {
	Probe    string
	Programs []progObs
	Maps     []mapObs
}

type observation struct {
	Proc   procObs
	Probes []probeObs
}

func observeProgram(name string, prog *ebpf.Program, stats *bpfStatsState) progObs {
	out := progObs{Name: name}
	if !stats.Available || !stats.Enabled {
		out.Reason = stats.Reason
		if out.Reason == "" {
			out.Reason = "bpf program run statistics unavailable"
		}
		return out
	}
	st, err := queryProgStats(prog)
	if err != nil {
		out.Reason = "bpf_prog_info query failed: " + err.Error()
		return out
	}
	rt, rc := st.RunTimeNs, st.RunCnt
	out.RunTimeNs = &rt
	out.RunCnt = &rc
	return out
}

func observeMap(name string, m *ebpf.Map) mapObs {
	out := mapObs{Name: name}
	st, err := queryMapStat(m)
	if err != nil {
		out.Reason = "bpf_map_info query failed: " + err.Error()
		return out
	}
	if !st.MemlockOK {
		out.Reason = "map memlock bytes unavailable via bpf_map_info/fdinfo"
		return out
	}
	v := st.MemlockBytes
	out.MemlockBytes = &v
	return out
}

func collectObservation(targets []Target, stats *bpfStatsState) observation {
	obs := observation{Proc: readProcObs()}
	for _, t := range targets {
		po := probeObs{Probe: t.Name}
		seenP := map[string]bool{}
		seenM := map[string]bool{}
		if t.Walk != nil {
			t.Walk(func(kind, name string, prog *ebpf.Program, m *ebpf.Map) {
				switch kind {
				case "program":
					if prog == nil {
						return
					}
					if name == "" {
						name = "unknown"
					}
					if seenP[name] {
						return
					}
					seenP[name] = true
					po.Programs = append(po.Programs, observeProgram(name, prog, stats))
				case "map":
					if m == nil {
						return
					}
					if name == "" {
						name = "unknown"
					}
					if seenM[name] {
						return
					}
					seenM[name] = true
					po.Maps = append(po.Maps, observeMap(name, m))
				}
			})
		}
		sort.Slice(po.Programs, func(i, j int) bool { return po.Programs[i].Name < po.Programs[j].Name })
		sort.Slice(po.Maps, func(i, j int) bool { return po.Maps[i].Name < po.Maps[j].Name })
		obs.Probes = append(obs.Probes, po)
	}
	sort.Slice(obs.Probes, func(i, j int) bool { return obs.Probes[i].Probe < obs.Probes[j].Probe })
	return obs
}

// ---- 记录构造 ----

type budgetSnapshot struct {
	Available bool
	Limit     int64
	Used      int64
	PerProbe  map[string]int64
	Reason    string
}

func snapshotBudget(b *budget.Budget) budgetSnapshot {
	if b == nil {
		return budgetSnapshot{Reason: "map budget unavailable (nil)"}
	}
	snap := budgetSnapshot{Available: true, Limit: b.Limit(), Used: b.Used(), PerProbe: map[string]int64{}}
	names, vals := b.PerProbe()
	for i, n := range names {
		snap.PerProbe[n] = vals[i]
	}
	return snap
}

func metric(name string, value float64, labels map[string]any) map[string]any {
	m := map[string]any{"name": name, "value": value}
	if len(labels) > 0 {
		m["labels"] = labels
	}
	return m
}

// buildRecord 是开销窗口记录的纯构造函数（不触系统调用，便于 fixture 测试）。
// prev 为 nil 时按「无基线」处理（delta 字段缺席 + 结构化原因）。
func buildRecord(prev, cur observation, prevT, now time.Time, interval time.Duration,
	stats *bpfStatsState, b budgetSnapshot, estimates map[string]map[string]int64,
) map[string]any {
	rec := map[string]any{
		"observed_at": now.UTC().Format(time.RFC3339),
		"interval_s":  interval.Seconds(),
		"window_s":    now.Sub(prevT).Seconds(),
		"bpf_stats":   stats.record(),
	}
	metrics := make([]map[string]any, 0, 8)
	appendProcessRecord(rec, prev.Proc, cur.Proc, prevT, now, &metrics)

	prevProbes := map[string]probeObs{}
	for _, p := range prev.Probes {
		prevProbes[p.Probe] = p
	}

	budgetAtTop := map[string]any{}
	if b.Available {
		budgetAtTop["map_budget_limit"] = b.Limit
		budgetAtTop["map_budget_used"] = b.Used
		remaining := b.Limit - b.Used
		budgetAtTop["map_budget_remaining_bytes"] = remaining
		metrics = append(metrics, metric(MetricMapBudgetRemainingBytes, float64(remaining), nil))
	} else {
		budgetAtTop["reason"] = b.Reason
	}
	rec["map_budget"] = budgetAtTop

	probesOut := make([]map[string]any, 0, len(cur.Probes))
	for _, po := range cur.Probes {
		pr := map[string]any{"probe": po.Probe}
		prevPO := prevProbes[po.Probe]
		prevProgs := map[string]progObs{}
		for _, pg := range prevPO.Programs {
			prevProgs[pg.Name] = pg
		}

		programsOut := make([]map[string]any, 0, len(po.Programs))
		var (
			withStats, withoutStats int
			sumRT, sumRC            uint64
			sumRTDelta, sumRCDelta  uint64
			deltaUnavailable        []string
			firstReason             string
		)
		for _, pg := range po.Programs {
			entry := map[string]any{"name": pg.Name}
			if pg.RunTimeNs != nil && pg.RunCnt != nil {
				withStats++
				rt, rc := *pg.RunTimeNs, *pg.RunCnt
				entry["run_time_ns"] = rt
				entry["run_cnt"] = rc
				sumRT += rt
				sumRC += rc
				if prevPg, ok := prevProgs[pg.Name]; ok && prevPg.RunTimeNs != nil && prevPg.RunCnt != nil {
					if rt >= *prevPg.RunTimeNs && rc >= *prevPg.RunCnt {
						dRT := rt - *prevPg.RunTimeNs
						dRC := rc - *prevPg.RunCnt
						entry["run_time_ns_delta"] = dRT
						entry["run_cnt_delta"] = dRC
						sumRTDelta += dRT
						sumRCDelta += dRC
					} else {
						entry["delta_reason"] = "counter reset (program reloaded?)"
						deltaUnavailable = append(deltaUnavailable, pg.Name+": counter reset")
					}
				} else {
					entry["delta_reason"] = "baseline unavailable"
					deltaUnavailable = append(deltaUnavailable, pg.Name+": baseline unavailable")
				}
			} else {
				withoutStats++
				reason := pg.Reason
				if reason == "" {
					reason = "run_time_ns/run_cnt unavailable"
				}
				entry["run_time_reason"] = reason
				if firstReason == "" {
					firstReason = reason
				}
			}
			programsOut = append(programsOut, entry)
		}
		pr["programs"] = programsOut
		if len(po.Programs) > 0 {
			switch {
			case withoutStats == 0:
				pr["run_time_quality"] = "valid"
				pr["run_time_ns"] = sumRT
				pr["run_cnt"] = sumRC
				if len(deltaUnavailable) == 0 {
					pr["run_time_ns_delta"] = sumRTDelta
					pr["run_cnt_delta"] = sumRCDelta
					labels := map[string]any{"probe": po.Probe}
					metrics = append(metrics,
						metric(MetricProgRunTimeNs, float64(sumRTDelta), labels),
						metric(MetricProgRunCnt, float64(sumRCDelta), labels),
					)
				} else {
					pr["delta_reason"] = strings.Join(deltaUnavailable, "; ")
				}
			case withStats > 0:
				pr["run_time_quality"] = "partial"
				pr["run_time_reason"] = fmt.Sprintf("%d/%d programs lack run_time_ns/run_cnt (%s)",
					withoutStats, len(po.Programs), firstReason)
				pr["programs_with_stats"] = withStats
				pr["programs_without_stats"] = withoutStats
			default:
				pr["run_time_quality"] = "unsupported"
				pr["run_time_reason"] = firstReason
			}
		}

		mapsOut := make([]map[string]any, 0, len(po.Maps))
		var (
			mapsWithActual, mapsWithoutActual int
			sumActual                         uint64
			firstMapReason                    string
			estimateSum                       int64
			estimateSumOK                     = true
		)
		for _, mp := range po.Maps {
			entry := map[string]any{"name": mp.Name}
			if mp.MemlockBytes != nil {
				mapsWithActual++
				v := *mp.MemlockBytes
				entry["memlock_bytes"] = v
				sumActual += v
			} else {
				mapsWithoutActual++
				reason := mp.Reason
				if reason == "" {
					reason = "map memlock bytes unavailable"
				}
				entry["memlock_reason"] = reason
				if firstMapReason == "" {
					firstMapReason = reason
				}
			}
			if est, ok := estimates[po.Probe][mp.Name]; ok && est > 0 {
				entry["estimate_bytes"] = est
				estimateSum += est
			} else {
				estimateSumOK = false
			}
			mapsOut = append(mapsOut, entry)
		}
		pr["maps"] = mapsOut
		if len(po.Maps) > 0 {
			switch {
			case mapsWithoutActual == 0:
				pr["map_memlock_quality"] = "valid"
				pr["map_actual_bytes"] = sumActual
				labels := map[string]any{"probe": po.Probe}
				metrics = append(metrics, metric(MetricMapActualBytes, float64(sumActual), labels))
			case mapsWithActual > 0:
				pr["map_memlock_quality"] = "partial"
				pr["map_memlock_reason"] = fmt.Sprintf("%d/%d maps lack memlock bytes (%s)",
					mapsWithoutActual, len(po.Maps), firstMapReason)
				pr["maps_with_memlock"] = mapsWithActual
				pr["maps_without_memlock"] = mapsWithoutActual
			default:
				pr["map_memlock_quality"] = "unsupported"
				pr["map_memlock_reason"] = firstMapReason
			}
		}
		// 预算估算对照：优先取 budget.status 同源预留值，退而求 spec 逐 map 估算和。
		if b.Available {
			if est, ok := b.PerProbe[po.Probe]; ok {
				pr["map_estimate_bytes"] = est
				pr["map_estimate_source"] = "budget-reserved"
				metrics = append(metrics, metric(MetricMapEstimateBytes, float64(est), map[string]any{"probe": po.Probe}))
				if v, ok := pr["map_actual_bytes"]; ok {
					pr["map_headroom_bytes"] = est - int64(v.(uint64))
				}
			} else if len(po.Maps) > 0 && estimateSumOK {
				pr["map_estimate_bytes"] = estimateSum
				pr["map_estimate_source"] = "spec-sum"
				metrics = append(metrics, metric(MetricMapEstimateBytes, float64(estimateSum), map[string]any{"probe": po.Probe}))
				if v, ok := pr["map_actual_bytes"]; ok {
					pr["map_headroom_bytes"] = estimateSum - int64(v.(uint64))
				}
			} else if len(po.Maps) > 0 {
				pr["map_estimate_reason"] = "no budget reservation or complete spec estimate"
			}
		} else if len(po.Maps) > 0 {
			pr["map_estimate_reason"] = b.Reason
		}
		probesOut = append(probesOut, pr)
	}
	rec["probes"] = probesOut
	rec["metrics"] = metrics
	return rec
}

func appendProcessRecord(rec map[string]any, prev, cur procObs, prevT, now time.Time, metrics *[]map[string]any) {
	p := map[string]any{"pid": os.Getpid()}
	if cur.RSSBytes != nil {
		p["rss_bytes"] = *cur.RSSBytes
		p["rss_kib"] = *cur.RSSBytes / 1024
		*metrics = append(*metrics, metric(MetricRSSBytes, float64(*cur.RSSBytes), nil))
	} else {
		p["rss_reason"] = cur.RSSReason
	}
	if cur.UtimeTicks != nil && cur.StimeTicks != nil {
		p["cpu_ticks_hz"] = userHZ
		p["cpu_user_ticks"] = *cur.UtimeTicks
		p["cpu_system_ticks"] = *cur.StimeTicks
		p["cpu_user_seconds"] = float64(*cur.UtimeTicks) / userHZ
		p["cpu_system_seconds"] = float64(*cur.StimeTicks) / userHZ
		if prev.UtimeTicks != nil && prev.StimeTicks != nil &&
			*cur.UtimeTicks >= *prev.UtimeTicks && *cur.StimeTicks >= *prev.StimeTicks {
			dTicks := (*cur.UtimeTicks - *prev.UtimeTicks) + (*cur.StimeTicks - *prev.StimeTicks)
			p["cpu_ticks_delta"] = dTicks
			p["cpu_seconds_delta"] = float64(dTicks) / userHZ
			dt := now.Sub(prevT).Seconds()
			if dt > 0 {
				util := float64(dTicks) / userHZ / dt * 100
				p["cpu_util_percent"] = util
				*metrics = append(*metrics, metric(MetricCPUUtilPercent, util, nil))
			} else {
				p["cpu_util_reason"] = "non-positive window duration"
			}
		} else {
			p["cpu_delta_reason"] = "baseline unavailable or counter reset"
		}
	} else {
		p["cpu_reason"] = cur.CPUReason
	}
	rec["process"] = p
}

// ---- Sampler ----

// Sampler 周期采样并发射 sensor.overhead 记录。
type Sampler struct {
	interval  time.Duration
	em        Emitter
	targets   []Target
	budget    *budget.Budget
	estimates map[string]map[string]int64
}

// New 构造采样器；interval <= 0（默认关闭）或 em 为 nil 时返回 nil——
// 调用方据此保证默认关闭时不启动任何采样循环/不调用 bpf info 系统调用。
func New(em Emitter, interval time.Duration, targets []Target, b *budget.Budget) *Sampler {
	if interval <= 0 || em == nil {
		return nil
	}
	est := make(map[string]map[string]int64, len(targets))
	for _, t := range targets {
		if len(t.MapEstimates) > 0 {
			est[t.Name] = t.MapEstimates
		}
	}
	return &Sampler{
		interval:  interval,
		em:        em,
		targets:   append([]Target(nil), targets...),
		budget:    b,
		estimates: est,
	}
}

// Run 阻塞执行周期采样直到 ctx 结束；nil/interval<=0 直接返回（不采样）。
func (s *Sampler) Run(ctx context.Context) {
	if s == nil || s.interval <= 0 || s.em == nil {
		return
	}
	stats := detectBPFStats()
	defer stats.close()
	prev := collectObservation(s.targets, stats)
	prevT := nowFn()
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := nowFn()
			cur := collectObservation(s.targets, stats)
			rec := buildRecord(prev, cur, prevT, now, s.interval, stats,
				snapshotBudget(s.budget), s.estimates)
			_ = s.em.EmitSensorRecord(RecordName, rec)
			prev = cur
			prevT = now
		}
	}
}
