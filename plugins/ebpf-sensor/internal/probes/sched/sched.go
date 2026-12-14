// Package sched 实现 CPU 调度延迟探针（manage-agent#10）。
//
// 采集内容与降级路径：
//   - Run Queue 等待延迟 log2 直方图（内核侧 per-CPU 聚合，用户态按窗口读取清零）；
//   - 上下文切换速率（自愿/被抢占）、CPU 迁移计数；
//   - 进程级调度等待 Top-K（LRU 上限 4096，fork 风暴自动淘汰，不超限）；
//   - sched_wakeup_new / sched_migrate_task 缺失时自动降级（记录原因，不影响主探针）；
//   - runq_start 唤醒缓存由 sched_process_exit + 用户态孤儿清扫（2×窗口 TTL）回收。
//
// 事件输出：每窗口一条 sched.runqlat 直方图批次事件（value=p99 桶上界近似，
// 完整直方图与 per-CPU 分位经 artifact_ref 关联）。
//
// 本探针不依赖内核 BTF（经典 tracepoint + 手工 ctx 结构），事件传输也不需要
// ringbuf/perfbuf——所有数据经 map 读取。加载失败/能力缺失时探针仅自身
// unsupported，不影响其余探针。
package sched

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/histolog"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
)

//go:generate bash ../../../bpf-generate.sh sched bpf/sched_kern.c

// Name 是探针标识（与 features.DefaultRequirements 一致）。
const Name = "sched_runqlat"

// Kind 是本探针产出事件的共享契约 kind。
const Kind = "sched.runqlat"

// 采集窗口默认 15s，允许 15~60s（与探针通用契约一致）。
const (
	defaultInterval = 15 * time.Second
	topK            = 5
	// orphanFactor：唤醒时间戳超过 2×窗口视为孤儿（进程唤醒后未发生切换的残留）。
	// 由 sched_process_exit 逐条清理为主，这里兜底。
	orphanFactor = 2
)

// Probe 是 CPU 调度延迟探针。
type Probe struct {
	em       probes.Emitter
	interval time.Duration
	agentID  string
	cri      probes.ContainerEnricher // 可选容器富化（#61，nil = 未启用）

	mu       sync.Mutex
	links    []link.Link
	objs     *schedObjects
	degraded []string
	closed   bool
}

// New 构造探针；em 为事件发射器，agentID 为节点上 manage-agent 的标识
// （当前单机部署取主机名，#6 能力协商接入后由宿主下发）。
func New(em probes.Emitter, interval time.Duration, agentID string) *Probe {
	if interval <= 0 {
		interval = defaultInterval
	}
	return &Probe{em: em, interval: interval, agentID: agentID}
}

// SetContainerEnricher 注入 CRI 容器元数据富化器（#61；Start 前调用）。
func (p *Probe) SetContainerEnricher(e probes.ContainerEnricher) { p.cri = e }

// Name 实现 probes.Probe。
func (p *Probe) Name() string { return Name }

// SpecForBudget 实现 probes.BudgetSpecProvider（#14 map 内存预算核算）。
func (p *Probe) SpecForBudget() (*ebpf.CollectionSpec, error) { return loadSched() }

// Check 实现 probes.Probe：本探针只需要 bpf(2) 可达与 tracepoint 程序可加载，
// 不需要 BTF，也不需要事件传输通道。
func (p *Probe) Check(rep features.Report) probes.Decision {
	var reasons []string
	if !rep.Supports(features.CheckBPFSyscall) {
		reasons = append(reasons, features.CheckBPFSyscall+": "+rep.Reason(features.CheckBPFSyscall))
	}
	if !rep.Supports(features.CheckTracepoint) {
		reasons = append(reasons, features.CheckTracepoint+": "+rep.Reason(features.CheckTracepoint))
	}
	if len(reasons) > 0 {
		return probes.Decision{Enabled: false, Reason: strings.Join(reasons, "; ")}
	}
	return probes.Decision{Enabled: true}
}

// Start 实现 probes.Probe：加载对象、挂载 tracepoint、启动采集循环。
func (p *Probe) Start(ctx context.Context) error {
	objs := &schedObjects{}
	if err := loadSchedObjects(objs, nil); err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}
	p.objs = objs

	// 必备 tracepoint：缺失任一则整体启动失败（全部回收）。
	for _, tp := range []struct {
		group, name string
		prog        *ebpf.Program
	}{
		{"sched", "sched_switch", objs.TpSwitch},
		{"sched", "sched_wakeup", objs.TpWakeup},
		{"sched", "sched_process_fork", objs.TpFork},
		{"sched", "sched_process_exit", objs.TpExit},
	} {
		l, err := link.Tracepoint(tp.group, tp.name, tp.prog, nil)
		if err != nil {
			_ = objs.Close()
			return fmt.Errorf("attach %s:%s: %w", tp.group, tp.name, err)
		}
		p.mu.Lock()
		p.links = append(p.links, l)
		p.mu.Unlock()
	}

	// 可选 tracepoint：缺失时降级并记录原因。
	for _, tp := range []struct {
		group, name string
		prog        *ebpf.Program
	}{
		{"sched", "sched_wakeup_new", objs.TpWakeupNew},
		{"sched", "sched_migrate_task", objs.TpMigrate},
	} {
		l, err := link.Tracepoint(tp.group, tp.name, tp.prog, nil)
		if err != nil {
			p.recordDegraded(fmt.Sprintf("attach %s:%s unavailable (%v)", tp.group, tp.name, err))
			continue
		}
		p.mu.Lock()
		p.links = append(p.links, l)
		p.mu.Unlock()
	}

	go p.run(ctx)
	return nil
}

// Close 实现 probes.Probe：卸载全部 link/program/map（幂等）。
func (p *Probe) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	return p.closeLocked()
}

func (p *Probe) closeAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.closed = true
		_ = p.closeLocked()
	}
}

func (p *Probe) closeLocked() error {
	var errs []string
	for _, l := range p.links {
		if err := l.Close(); err != nil {
			errs = append(errs, err.Error())
		}
	}
	p.links = nil
	if p.objs != nil {
		if err := p.objs.Close(); err != nil {
			errs = append(errs, err.Error())
		}
		p.objs = nil
	}
	if len(errs) > 0 {
		return fmt.Errorf("close sched probe: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (p *Probe) recordDegraded(reason string) {
	p.mu.Lock()
	p.degraded = append(p.degraded, reason)
	p.mu.Unlock()
	_ = p.em.EmitSensorRecord("probe.status", map[string]any{
		"probe":  Name,
		"phase":  "degraded",
		"reason": reason,
	})
}

// run 是采集主循环：每窗口读取并清零 per-CPU map，发射事件，直到 ctx 结束。
func (p *Probe) run(ctx context.Context) {
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			st, err := p.collect(now)
			if err != nil {
				_ = p.em.EmitSensorRecord("probe.status", map[string]any{
					"probe":  Name,
					"phase":  "collect-error",
					"reason": err.Error(),
				})
				continue
			}
			if err := p.emitWindow(st); err != nil {
				_ = p.em.EmitSensorRecord("probe.status", map[string]any{
					"probe":  Name,
					"phase":  "emit-error",
					"reason": err.Error(),
				})
			}
		}
	}
}

// collect 读取全部内核聚合状态并清零计数类 map。
func (p *Probe) collect(now time.Time) (windowStats, error) {
	var st windowStats
	st.WindowEnd = now
	st.WindowStart = now.Add(-p.interval)

	// 全局直方图（per-CPU 读取后清零）。
	var perCPUHist []schedCpuHist
	if err := p.objs.RunqHist.Lookup(uint32(0), &perCPUHist); err != nil {
		return st, fmt.Errorf("lookup runq_hist: %w", err)
	}
	st.PerCPUHist = make([][]uint64, len(perCPUHist))
	for i, h := range perCPUHist {
		st.PerCPUHist[i] = h.Slots[:]
	}
	st.Hist = aggregateHist(perCPUHist)
	zero := make([]schedCpuHist, len(perCPUHist))
	if err := p.objs.RunqHist.Put(uint32(0), zero); err != nil {
		return st, fmt.Errorf("reset runq_hist: %w", err)
	}

	// 计数器（per-CPU 读取后清零）。
	var perCPUCnt []schedCpuCounters
	if err := p.objs.RunqCounters.Lookup(uint32(0), &perCPUCnt); err != nil {
		return st, fmt.Errorf("lookup runq_counters: %w", err)
	}
	st.Counters = aggregateCounters(perCPUCnt)
	zeroC := make([]schedCpuCounters, len(perCPUCnt))
	if err := p.objs.RunqCounters.Put(uint32(0), zeroC); err != nil {
		return st, fmt.Errorf("reset runq_counters: %w", err)
	}

	// 进程级聚合快照并清空：优先批量查删（#52 第二轮，每批一次 bpf(2)），
	// 批量不可用时回退原逐键 Iterate+Delete。
	st.Procs = map[uint32]schedProcStat{}
	var tgid uint32
	procDrained, err := probes.DrainBatch(p.objs.RunqProc, func(k uint32, v schedProcStat) error {
		st.Procs[k] = v
		st.ProcKeys = append(st.ProcKeys, k)
		return nil
	})
	if err != nil {
		return st, fmt.Errorf("clear runq_proc: %w", err)
	}
	if !procDrained {
		var ps schedProcStat
		iter := p.objs.RunqProc.Iterate()
		for iter.Next(&tgid, &ps) {
			st.Procs[tgid] = ps
			st.ProcKeys = append(st.ProcKeys, tgid)
		}
		if err := iter.Err(); err != nil {
			return st, fmt.Errorf("iterate runq_proc: %w", err)
		}
		for _, k := range st.ProcKeys {
			if err := p.objs.RunqProc.Delete(k); err != nil && !isNotFound(err) {
				return st, fmt.Errorf("clear runq_proc[%d]: %w", k, err)
			}
		}
	}
	st.Top = topProcs(st.Procs, topK)

	// 孤儿唤醒条目清扫：超过 2×窗口未发生切换的时间戳删除并计数。
	// 扫描与删除都走批量（不可用即回退逐键，语义一致）。
	mono, err := kernelMonotonicNS()
	if err != nil {
		return st, fmt.Errorf("read CLOCK_MONOTONIC: %w", err)
	}
	cutoff := uint64(0)
	if mono > uint64(orphanFactor)*uint64(p.interval.Nanoseconds()) {
		cutoff = mono - uint64(orphanFactor)*uint64(p.interval.Nanoseconds())
	}
	var pid uint32
	var rs schedRunqStart
	sweepDone, err := probes.ScanBatch(p.objs.RunqStart, func(k uint32, v schedRunqStart) error {
		if cutoff > 0 && v.Ts < cutoff {
			st.OrphanPIDs = append(st.OrphanPIDs, k)
		}
		return nil
	})
	if err != nil {
		return st, fmt.Errorf("sweep runq_start: %w", err)
	}
	if !sweepDone {
		// 半途失败的扫描结果与回退全量重扫会重复，先清空。
		st.OrphanPIDs = st.OrphanPIDs[:0]
		sweep := p.objs.RunqStart.Iterate()
		for sweep.Next(&pid, &rs) {
			if cutoff > 0 && rs.Ts < cutoff {
				st.OrphanPIDs = append(st.OrphanPIDs, pid)
			}
		}
		if err := sweep.Err(); err != nil {
			return st, fmt.Errorf("iterate runq_start: %w", err)
		}
	}
	delDone, err := probes.DeleteBatchKeys(p.objs.RunqStart, st.OrphanPIDs)
	if err != nil {
		return st, fmt.Errorf("clear orphan runq_start: %w", err)
	}
	if !delDone {
		for _, k := range st.OrphanPIDs {
			if err := p.objs.RunqStart.Delete(k); err != nil && !isNotFound(err) {
				return st, fmt.Errorf("clear orphan runq_start[%d]: %w", k, err)
			}
		}
	}
	st.OrphansCleaned = uint64(len(st.OrphanPIDs))

	p.mu.Lock()
	st.Degraded = append([]string(nil), p.degraded...)
	p.mu.Unlock()
	return st, nil
}

// emitWindow 发射窗口事件：直方图批次（契约事件 + 产物）与聚合统计本地记录。
func (p *Probe) emitWindow(st windowStats) error {
	windowS := st.WindowEnd.Sub(st.WindowStart).Seconds()
	if windowS <= 0 {
		windowS = p.interval.Seconds()
	}
	switchesPerSec := float64(st.Counters.Switches) / windowS

	// 本地统计记录（无样本也输出，供上下文切换速率与降级状态可观测）。
	err := p.em.EmitSensorRecord("sched.stats", map[string]any{
		"probe":            Name,
		"window_start":     st.WindowStart.UTC().Format("2006-01-02T15:04:05Z"),
		"window_end":       st.WindowEnd.UTC().Format("2006-01-02T15:04:05Z"),
		"window_s":         windowS,
		"switches":         st.Counters.Switches,
		"switches_per_sec": switchesPerSec,
		"voluntary":        st.Counters.SwitchesVoluntary,
		"involuntary":      st.Counters.SwitchesPreempt,
		"migrations":       st.Counters.Migrations,
		"wakeups":          st.Counters.Wakeups,
		"start_dropped":    st.Counters.StartDropped,
		"orphans_cleaned":  st.OrphansCleaned,
		"degraded":         st.Degraded,
	})
	if err != nil {
		return err
	}

	if histolog.Total(st.Hist) == 0 {
		return nil // 空窗口不发契约事件（直方图桶不能为空）
	}

	histJSON, err := json.Marshal(histolog.HistogramMap(st.Hist))
	if err != nil {
		return err
	}
	labels := map[string]any{
		"quality":          features.QualityValid,
		"agent_id":         p.agentID,
		"window_start":     st.WindowStart.UTC().Format("2006-01-02T15:04:05Z"),
		"window_end":       st.WindowEnd.UTC().Format("2006-01-02T15:04:05Z"),
		"window_s":         windowS,
		"switches":         st.Counters.Switches,
		"switches_per_sec": switchesPerSec,
		"voluntary":        st.Counters.SwitchesVoluntary,
		"involuntary":      st.Counters.SwitchesPreempt,
		"migrations":       st.Counters.Migrations,
		"wakeups":          st.Counters.Wakeups,
		"start_dropped":    st.Counters.StartDropped,
		"orphans_cleaned":  st.OrphansCleaned,
		"degraded":         len(st.Degraded) > 0,
	}
	if len(st.Top) > 0 {
		labels["top_pid"] = st.Top[0].PID
		labels["top_comm"] = st.Top[0].Comm
		labels["top_wait_count"] = st.Top[0].WaitCount
		labels["top_wait_ns"] = st.Top[0].WaitNS
		// #61：Top-1 等待进程的容器标签并入事件标签（未解析/富化器缺席 → 不合入）。
		probes.MergeContainerLabels(labels, p.cri, st.Top[0].PID)
	}

	// per-CPU 分位摘要与 Top-K 进程附加在产物记录上；每条 top 条目按自己的
	// pid 合并容器标签（与 irq/reclaim 的逐条口径一致）。
	top := topJSON(st.Top)
	for _, e := range top {
		if pid, ok := e["pid"].(uint32); ok {
			probes.MergeContainerLabels(e, p.cri, pid)
		}
	}
	extra := map[string]any{"per_cpu": perCPUSummary(st.PerCPUHist), "top": top}
	return p.em.EmitHistogramBatch(Kind, histJSON, bpfevent.EventOptions{Labels: labels}, extra)
}

// windowStats 是一个采集窗口的内核聚合快照（纯数据，便于单测）。
type windowStats struct {
	WindowStart, WindowEnd time.Time
	Hist                   []uint64
	PerCPUHist             [][]uint64
	Counters               schedCpuCounters
	Procs                  map[uint32]schedProcStat
	ProcKeys               []uint32
	Top                    []procTop
	OrphanPIDs             []uint32
	OrphansCleaned         uint64
	Degraded               []string
}

// procTop 是进程级等待聚合的 Top-K 条目。
type procTop struct {
	PID       uint32
	Comm      string
	WaitNS    uint64
	WaitCount uint64
}

// aggregateHist 汇总每 CPU 直方图为全局 slot 计数。
func aggregateHist(perCPU []schedCpuHist) []uint64 {
	out := make([]uint64, histolog.MaxSlots)
	for _, h := range perCPU {
		for i := 0; i < histolog.MaxSlots && i < len(h.Slots); i++ {
			out[i] += h.Slots[i]
		}
	}
	return out
}

// aggregateCounters 汇总每 CPU 计数器。
func aggregateCounters(perCPU []schedCpuCounters) schedCpuCounters {
	var out schedCpuCounters
	for _, c := range perCPU {
		out.Switches += c.Switches
		out.SwitchesVoluntary += c.SwitchesVoluntary
		out.SwitchesPreempt += c.SwitchesPreempt
		out.Migrations += c.Migrations
		out.StartDropped += c.StartDropped
		out.Wakeups += c.Wakeups
	}
	return out
}

// topProcs 返回按累计等待时长降序的前 k 个进程。
func topProcs(m map[uint32]schedProcStat, k int) []procTop {
	if k <= 0 {
		return nil
	}
	all := make([]procTop, 0, len(m))
	for pid, ps := range m {
		all = append(all, procTop{
			PID:       pid,
			Comm:      commString(ps.Comm),
			WaitNS:    ps.WaitNs,
			WaitCount: ps.WaitCount,
		})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].WaitNS != all[j].WaitNS {
			return all[i].WaitNS > all[j].WaitNS
		}
		return all[i].PID < all[j].PID
	})
	if len(all) > k {
		all = all[:k]
	}
	return all
}

// commString 把内核定长 comm（int8 数组）转为字符串。
func commString(b [16]int8) string {
	buf := make([]byte, 0, len(b))
	for _, c := range b {
		if c == 0 {
			break
		}
		buf = append(buf, byte(c))
	}
	return string(buf)
}

// perCPUSummary 输出每 CPU 的样本数与分位（桶上界近似）。
func perCPUSummary(perCPU [][]uint64) []map[string]any {
	out := make([]map[string]any, 0, len(perCPU))
	for cpu, slots := range perCPU {
		total := histolog.Total(slots)
		if total == 0 {
			continue
		}
		sum, err := histSummary(histolog.HistogramMap(slots))
		if err != nil {
			continue
		}
		out = append(out, map[string]any{
			"cpu":    cpu,
			"count":  total,
			"p50_ns": sum.P50,
			"p99_ns": sum.P99,
		})
	}
	return out
}

// topJSON 把 Top-K 转为产物记录字段。
func topJSON(top []procTop) []map[string]any {
	out := make([]map[string]any, 0, len(top))
	for _, t := range top {
		out = append(out, map[string]any{
			"pid": t.PID, "comm": t.Comm,
			"wait_ns": t.WaitNS, "wait_count": t.WaitCount,
		})
	}
	return out
}

// kernelMonotonicNS 读取内核 CLOCK_MONOTONIC（与 bpf_ktime_get_ns 同源），
// 用于孤儿唤醒条目的 TTL 判断。
func kernelMonotonicNS() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec), nil
}

// isNotFound 判断 map 删除/查找错误是否为键不存在（竞态下可忽略）。
func isNotFound(err error) bool {
	return err == ebpf.ErrKeyNotExist || strings.Contains(err.Error(), "key does not exist")
}

// histSummary 在内存直方图对象上计算分位摘要。
// bpfevent 的校验器要求 json.Number 形态，这里经 JSON 往返转换。
func histSummary(histMap map[string]any) (bpfevent.HistogramSummary, error) {
	raw, err := json.Marshal(histMap)
	if err != nil {
		return bpfevent.HistogramSummary{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return bpfevent.HistogramSummary{}, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return bpfevent.HistogramSummary{}, fmt.Errorf("histogram JSON 不是对象")
	}
	return bpfevent.HistogramSummaryOf(obj)
}
