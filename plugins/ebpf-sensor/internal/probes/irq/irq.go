// Package irq 实现中断/软中断耗时与进程唤醒延迟探针（manage-agent#23）。
//
// 采集内容与降级路径：
//   - irq.hardirq µs 直方图：irq:irq_handler_entry/exit 配对，按 IRQ 号聚合，
//     设备名由用户态经 /proc/interrupts 映射（容器内不可见时保留 IRQ 编号）；
//   - irq.softirq µs 直方图：irq:softirq_entry/exit，按 vec 号聚合，用户态
//     映射为 HI/TIMER/NET_TX/NET_RX/BLOCK/IRQ_POLL/TASKLET/SCHED/HRTIMER/RCU；
//   - sched.wakeup_latency ns 直方图：仅「跨核唤醒」子集（target_cpu != 唤醒
//     所在 CPU 的远程入队路径）——与 #10 runqlat（全量入队→上核）互补，
//     同核唤醒计入 local_wakeups 供总量核对；
//   - sched.migrations：sched_migrate_task 计数（可选挂载点，缺失降级）；
//   - 嵌套与离群（#48 审计结论，单测 pairSim 镜像验证）：entry/exit 按
//     (CPU 隐含)×槽位（IRQ 号/vec 号）独立配对——同 CPU 不同 id 嵌套不串扰，
//     同一 id 同一 CPU 不可能重入（中断线屏蔽/softirq 不嵌套），硬中断打断
//     软中断走两张独立 map；exit 无 entry 计 exits_no_start，残留 ts 被下次
//     entry 覆盖（无负延迟），时延超 1s 钳制并计 truncated；
//   - 覆盖上界：irq≥256（GICv3 ARM64 可能超）/vec≥32 不入直方图，entry 侧
//     计 out_of_range 并逐窗 degraded 可见（对账差值可解释，绝不静默丢）；
//   - 唤醒起点孤儿由 sched_process_exit 之外的 2×窗口用户态清扫兜底。
//
// 高频中断全部内核侧聚合（IRQ 256 / vec 32 条目有界），不逐条上报事件。
//
// 事件输出：每窗口按 IRQ/vec 发射 irq.hardirq / irq.softirq 直方图批次
// （value=p99 桶上界近似）、sched.wakeup_latency 直方图批次、sched.migrations
// 计数事件（Top 进程），另有 irq.stats / wake.stats 本地记录。
package irq

//go:generate bash ../../../bpf-generate.sh irq bpf/irq_kern.c

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/cri"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/histolog"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
)

// Name 是探针标识（与 features.DefaultRequirements 一致）。
const Name = "irq_wakeup"

// 契约 kind。
const (
	KindHardIRQ  = "irq.hardirq"
	KindSoftIRQ  = "irq.softirq"
	KindWake     = "sched.wakeup_latency"
	KindMigr     = "sched.migrations"
)

const (
	defaultInterval = 15 * time.Second
	topK            = 8
	orphanFactor    = 2

	// 直方图覆盖上界（与 C 侧 IRQ_MAX_SLOTS / SOFTIRQ_MAX_VECS 严格一致）。
	irqMaxSlots    = 256
	softirqMaxVecs = 32
)

// softirqNames 是 vec 号 → 名称（内核 softirq 向量表，2.6 起稳定 ABI）。
var softirqNames = [10]string{
	"HI", "TIMER", "NET_TX", "NET_RX", "BLOCK",
	"IRQ_POLL", "TASKLET", "SCHED", "HRTIMER", "RCU",
}

// softIRQLabel 超出已知表时如实输出 vec<N>。
func softIRQLabel(vec uint32) string {
	if vec < uint32(len(softirqNames)) {
		return softirqNames[vec]
	}
	return "vec" + strconv.FormatUint(uint64(vec), 10)
}

// Probe 是中断/软中断/唤醒延迟探针。
type Probe struct {
	em       probes.Emitter
	interval time.Duration
	agentID  string

	irqNames   map[uint32]string
	irqNamesMu sync.Mutex
	interrupts func() (string, error) // /proc/interrupts 文本来源（可注入）
	cri        *cri.Resolver          // 容器元数据富化（可选，nil = 未启用）

	mu       sync.Mutex
	links    []link.Link
	objs     *irqObjects
	degraded []string
	closed   bool
}

// New 构造探针。
func New(em probes.Emitter, interval time.Duration, agentID string) *Probe {
	if interval <= 0 {
		interval = defaultInterval
	}
	return &Probe{
		em:         em,
		interval:   interval,
		agentID:    agentID,
		irqNames:   map[uint32]string{},
		interrupts: readProcInterrupts,
	}
}

// Name 实现 probes.Probe。
func (p *Probe) Name() string { return Name }

// SetContainerEnricher 注入 CRI 容器元数据富化器（#15；Start 前调用）。
func (p *Probe) SetContainerEnricher(r *cri.Resolver) { p.cri = r }

// SpecForBudget 实现 probes.BudgetSpecProvider（#14 map 内存预算核算）。
func (p *Probe) SpecForBudget() (*ebpf.CollectionSpec, error) { return loadIrq() }

// Check 实现 probes.Probe：经典 tracepoint + map 聚合，无 BTF / 事件通道依赖。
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

// Start 实现 probes.Probe。
func (p *Probe) Start(ctx context.Context) error {
	objs := &irqObjects{}
	if err := loadIrqObjects(objs, nil); err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}

	// 必备 tracepoint。
	required := []struct {
		group, name string
		prog        *ebpf.Program
	}{
		{"irq", "irq_handler_entry", objs.TpIrqEntry},
		{"irq", "irq_handler_exit", objs.TpIrqExit},
		{"irq", "softirq_entry", objs.TpSoftirqEntry},
		{"irq", "softirq_exit", objs.TpSoftirqExit},
		{"sched", "sched_wakeup", objs.TpWakeup},
		{"sched", "sched_switch", objs.TpSwitch},
	}
	for _, tp := range required {
		l, err := link.Tracepoint(tp.group, tp.name, tp.prog, nil)
		if err != nil {
			_ = objs.Close()
			return fmt.Errorf("attach %s:%s: %w", tp.group, tp.name, err)
		}
		p.mu.Lock()
		p.links = append(p.links, l)
		p.mu.Unlock()
	}

	// sched_migrate_task 布局（#63 实证修复）：字段序随内核变化，启动时从
	// tracefs format 解析偏移写进 mig_cfg（解析逻辑见 migrate_layout.go）；
	// 解析失败只影响 pid/comm 归属——迁移总数照常计数（BPF 侧 valid=0 即
	// 只计数，绝不按猜的偏移读）。用 appendDegraded 而非 recordDegraded：
	// Start 内发 probe.status 会抢在 runner 的 started 之前，矩阵 harness
	// 按首个相位判终态会误判（同 offcpu flushPendingDegraded 的约束）。
	if layout, ok := parseMigrateFormat(readTracefsFile(migrateFormatRel)); ok {
		if err := objs.MigCfg.Put(uint32(0), layout); err != nil {
			p.appendDegraded(fmt.Sprintf(
				"sched_migrate_task layout push failed (%v): migrations counted without Top-K attribution", err))
		}
	} else {
		p.appendDegraded("sched_migrate_task layout unavailable (tracefs format unreadable or unrecognized): migrations counted without Top-K attribution")
	}

	// 可选：sched_migrate_task（缺失时仅迁移计数维度缺失）。
	if l, err := link.Tracepoint("sched", "sched_migrate_task", objs.TpMigrate, nil); err == nil {
		p.mu.Lock()
		p.links = append(p.links, l)
		p.mu.Unlock()
	} else {
		p.recordDegraded(fmt.Sprintf("attach sched:sched_migrate_task unavailable (%v): sched.migrations 维度缺失", err))
	}

	// 挂载全部成功后才登记 objs：tick/Close 都按 p.objs 取用。
	// 漏掉这一步会让 p.objs 恒为 nil —— 每个采集窗口都报 "probe not started"，
	// 探针看着 started 却永远发不出 irq 统计（oom/blockio/vfs 等同类探针都在
	// Start 里登记）。
	p.mu.Lock()
	p.objs = objs
	p.mu.Unlock()

	go p.run(ctx)
	return nil
}

// Close 实现 probes.Probe（幂等）。
func (p *Probe) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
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
		return fmt.Errorf("close irq probe: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (p *Probe) recordDegraded(reason string) {
	p.appendDegraded(reason)
	_ = p.em.EmitSensorRecord("probe.status", map[string]any{
		"probe": Name, "phase": "degraded", "reason": reason,
	})
}

// appendDegraded 只记录降级原因、不发 probe.status。Start 内发 degraded 会
// 抢在 runner 的 started 之前，矩阵 harness 按**首个**相位判终态会误判
// （同 offcpu flushPendingDegraded 的约束）；原因仍随首个窗口的
// irq.stats / wake.stats 的 degraded 字段如实上报。
func (p *Probe) appendDegraded(reason string) {
	p.mu.Lock()
	p.degraded = append(p.degraded, reason)
	p.mu.Unlock()
}

func (p *Probe) run(ctx context.Context) {
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			w, err := p.collect(now)
			if err != nil {
				_ = p.em.EmitSensorRecord("probe.status", map[string]any{
					"probe": Name, "phase": "collect-error", "reason": err.Error(),
				})
				continue
			}
			if err := p.emit(w); err != nil {
				_ = p.em.EmitSensorRecord("probe.status", map[string]any{
					"probe": Name, "phase": "emit-error", "reason": err.Error(),
				})
			}
		}
	}
}

// ---- 数据形态（纯结构，供单测） ----

type aggStat struct {
	Slots []uint64
	Count uint64
}

type wakeProc struct {
	Comm    string
	Count   uint64
	TotalNS uint64
	MaxNS   uint64
}

type migEntry struct {
	Comm  string
	Count uint64
}

type window struct {
	WindowStart, WindowEnd time.Time

	IrqAggs    map[uint32]aggStat
	IrqKeys    []uint32
	SoftirqAggs map[uint32]aggStat
	SoftirqKeys []uint32
	IrqCounters struct {
		Entries      uint64
		Exits        uint64
		ExitsNoStart uint64
		Truncated    uint64
		OutOfRange   uint64 // irq≥256/vec≥32 不入直方图（#48：对账差值可解释）
	}

	WakeHist []uint64
	WakeProcs map[uint32]wakeProc
	WakeKeys []uint32
	Migs     map[uint32]migEntry
	MigKeys  []uint32
	WakeCounters struct {
		Wakeups       uint64
		LocalWakeups  uint64
		Recorded      uint64
		NoStart       uint64
		Truncated     uint64
		StartFull     uint64
		Migrations    uint64
	}
	OrphanPIDs     []uint32
	OrphansCleaned uint64

	Degraded []string
}

func newWindow() window {
	return window{
		IrqAggs: map[uint32]aggStat{}, SoftirqAggs: map[uint32]aggStat{},
		WakeProcs: map[uint32]wakeProc{}, Migs: map[uint32]migEntry{},
		WakeHist: make([]uint64, histolog.MaxSlots),
	}
}

// ---- 采集 ----

func (p *Probe) collect(now time.Time) (window, error) {
	p.mu.Lock()
	objs := p.objs
	p.mu.Unlock()
	if objs == nil {
		return newWindow(), fmt.Errorf("probe not started")
	}
	w := newWindow()
	w.WindowStart = now.Add(-p.interval)
	w.WindowEnd = now
	p.mu.Lock()
	w.Degraded = append([]string(nil), p.degraded...)
	p.mu.Unlock()

	// IRQ / softirq 聚合快照清零（percpu hash）。
	if err := collectAggs(objs.IrqStats, &w.IrqAggs, &w.IrqKeys); err != nil {
		return w, err
	}
	if err := collectAggs(objs.SoftirqStats, &w.SoftirqAggs, &w.SoftirqKeys); err != nil {
		return w, err
	}

	// IRQ 计数器。
	var perCPUIrq []irqIrqCounters
	if err := objs.IrqCounters.Lookup(uint32(0), &perCPUIrq); err != nil {
		return w, fmt.Errorf("lookup irq_counters: %w", err)
	}
	for _, c := range perCPUIrq {
		w.IrqCounters.Entries += c.Entries
		w.IrqCounters.Exits += c.Exits
		w.IrqCounters.ExitsNoStart += c.ExitsNoStart
		w.IrqCounters.Truncated += c.Truncated
		w.IrqCounters.OutOfRange += c.OutOfRange
	}
	zeroI := make([]irqIrqCounters, len(perCPUIrq))
	if err := objs.IrqCounters.Put(uint32(0), zeroI); err != nil {
		return w, fmt.Errorf("reset irq_counters: %w", err)
	}
	// #48：直方图覆盖范围之外的事件必须在本窗口显式可见（对账 gap 解释项）。
	if w.IrqCounters.OutOfRange > 0 {
		w.Degraded = append(w.Degraded, fmt.Sprintf(
			"IRQ/vec 超出直方图覆盖（irq>=%d/vec>=%d）：%d 次仅计入 irq.stats.out_of_range",
			irqMaxSlots, softirqMaxVecs, w.IrqCounters.OutOfRange))
	}

	// 唤醒直方图。
	var perCPUHist []irqWakeHist
	if err := objs.WakeHist.Lookup(uint32(0), &perCPUHist); err != nil {
		return w, fmt.Errorf("lookup wake_hist: %w", err)
	}
	for _, h := range perCPUHist {
		for i := 0; i < histolog.MaxSlots && i < len(h.Slots); i++ {
			w.WakeHist[i] += h.Slots[i]
		}
	}
	zeroH := make([]irqWakeHist, len(perCPUHist))
	if err := objs.WakeHist.Put(uint32(0), zeroH); err != nil {
		return w, fmt.Errorf("reset wake_hist: %w", err)
	}

	// 唤醒进程聚合快照清零：优先批量查删（#52 第二轮），不可用回退逐键。
	var pid uint32
	procDrained, err := probes.DrainBatch(objs.WakeProc, func(k uint32, wp irqWakeProcStat) error {
		w.WakeProcs[k] = wakeProc{Comm: commString(wp.Comm), Count: wp.Count, TotalNS: wp.TotalNs, MaxNS: wp.MaxNs}
		w.WakeKeys = append(w.WakeKeys, k)
		return nil
	})
	if err != nil {
		return w, fmt.Errorf("clear wake_proc: %w", err)
	}
	if !procDrained {
		var wp irqWakeProcStat
		iter := objs.WakeProc.Iterate()
		for iter.Next(&pid, &wp) {
			w.WakeProcs[pid] = wakeProc{Comm: commString(wp.Comm), Count: wp.Count, TotalNS: wp.TotalNs, MaxNS: wp.MaxNs}
			w.WakeKeys = append(w.WakeKeys, pid)
		}
		if err := iter.Err(); err != nil {
			return w, fmt.Errorf("iterate wake_proc: %w", err)
		}
		for _, k := range w.WakeKeys {
			if err := objs.WakeProc.Delete(k); err != nil && !isNotFound(err) {
				return w, fmt.Errorf("clear wake_proc[%d]: %w", k, err)
			}
		}
	}

	// 唤醒起点孤儿清扫（TTL 2×窗口）：扫描与删除都走批量，不可用回退逐键。
	mono, err := kernelMonotonicNS()
	if err != nil {
		return w, fmt.Errorf("read CLOCK_MONOTONIC: %w", err)
	}
	var cutoff uint64
	if mono > uint64(orphanFactor)*uint64(p.interval.Nanoseconds()) {
		cutoff = mono - uint64(orphanFactor)*uint64(p.interval.Nanoseconds())
	}
	var ws irqWakeStart
	sweepDone, err := probes.ScanBatch(objs.WakeStart, func(k uint32, v irqWakeStart) error {
		if cutoff > 0 && v.Ts < cutoff {
			w.OrphanPIDs = append(w.OrphanPIDs, k)
		}
		return nil
	})
	if err != nil {
		return w, fmt.Errorf("sweep wake_start: %w", err)
	}
	if !sweepDone {
		// 半途失败的扫描结果与回退全量重扫会重复，先清空。
		w.OrphanPIDs = w.OrphanPIDs[:0]
		sweep := objs.WakeStart.Iterate()
		for sweep.Next(&pid, &ws) {
			if cutoff > 0 && ws.Ts < cutoff {
				w.OrphanPIDs = append(w.OrphanPIDs, pid)
			}
		}
		if err := sweep.Err(); err != nil {
			return w, fmt.Errorf("iterate wake_start: %w", err)
		}
	}
	delDone, err := probes.DeleteBatchKeys(objs.WakeStart, w.OrphanPIDs)
	if err != nil {
		return w, fmt.Errorf("clear orphan wake_start: %w", err)
	}
	if !delDone {
		for _, k := range w.OrphanPIDs {
			if err := objs.WakeStart.Delete(k); err != nil && !isNotFound(err) {
				return w, fmt.Errorf("clear orphan wake_start[%d]: %w", k, err)
			}
		}
	}
	w.OrphansCleaned = uint64(len(w.OrphanPIDs))

	// 唤醒计数器。
	var perCPUWake []irqWakeCounters
	if err := objs.WakeCounters.Lookup(uint32(0), &perCPUWake); err != nil {
		return w, fmt.Errorf("lookup wake_counters: %w", err)
	}
	for _, c := range perCPUWake {
		w.WakeCounters.Wakeups += c.Wakeups
		w.WakeCounters.LocalWakeups += c.LocalWakeups
		w.WakeCounters.Recorded += c.Recorded
		w.WakeCounters.NoStart += c.NoStart
		w.WakeCounters.Truncated += c.Truncated
		w.WakeCounters.StartFull += c.StartFull
		w.WakeCounters.Migrations += c.Migrations
	}
	zeroW := make([]irqWakeCounters, len(perCPUWake))
	if err := objs.WakeCounters.Put(uint32(0), zeroW); err != nil {
		return w, fmt.Errorf("reset wake_counters: %w", err)
	}

	// 迁移进程聚合快照清零。mig_proc 是 PERCPU_HASH：读取必须用切片逐 CPU
	// 累加（传单个值会被 cilium/ebpf 拒绝：per-cpu value requires a slice），
	// comm 各 CPU 一致，取首个非空即可。优先批量查删（#52 第二轮）。
	var mid uint32
	migDrained, err := probes.DrainBatchPerCPU(objs.MigProc, 0, func(k uint32, perMig []irqMigStat) error {
		var e migEntry
		for i := range perMig {
			e.Count += perMig[i].Count
			if e.Comm == "" {
				e.Comm = commString(perMig[i].Comm)
			}
		}
		w.Migs[k] = e
		w.MigKeys = append(w.MigKeys, k)
		return nil
	})
	if err != nil {
		return w, fmt.Errorf("clear mig_proc: %w", err)
	}
	if !migDrained {
		var perMig []irqMigStat
		iterMig := objs.MigProc.Iterate()
		for iterMig.Next(&mid, &perMig) {
			var e migEntry
			for i := range perMig {
				e.Count += perMig[i].Count
				if e.Comm == "" {
					e.Comm = commString(perMig[i].Comm)
				}
			}
			w.Migs[mid] = e
			w.MigKeys = append(w.MigKeys, mid)
		}
		if err := iterMig.Err(); err != nil {
			return w, fmt.Errorf("iterate mig_proc: %w", err)
		}
		for _, k := range w.MigKeys {
			if err := objs.MigProc.Delete(k); err != nil && !isNotFound(err) {
				return w, fmt.Errorf("clear mig_proc[%d]: %w", k, err)
			}
		}
	}
	return w, nil
}

// collectAggs 快照并清零 IRQ/softirq 聚合（PERCPU_HASH）。批量查删优先
// （#52 第二轮；per-CPU 大 value 按 16 条/批限幅，控制瞬时缓冲），不可用
// 回退原逐键路径。
func collectAggs(m *ebpf.Map, out *map[uint32]aggStat, keys *[]uint32) error {
	drained, err := probes.DrainBatchPerCPU(m, 16, func(id uint32, perCPU []irqIrqAgg) error {
		st := aggStat{Slots: make([]uint64, histolog.MaxSlots)}
		for _, a := range perCPU {
			for i := 0; i < histolog.MaxSlots && i < len(a.Slots); i++ {
				st.Slots[i] += a.Slots[i]
			}
			st.Count += a.Count
		}
		(*out)[id] = st
		*keys = append(*keys, id)
		return nil
	})
	if err != nil {
		return fmt.Errorf("clear %s: %w", m.String(), err)
	}
	if drained {
		return nil
	}
	var id uint32
	var perCPU []irqIrqAgg
	iter := m.Iterate()
	for iter.Next(&id, &perCPU) {
		st := aggStat{Slots: make([]uint64, histolog.MaxSlots)}
		for _, a := range perCPU {
			for i := 0; i < histolog.MaxSlots && i < len(a.Slots); i++ {
				st.Slots[i] += a.Slots[i]
			}
			st.Count += a.Count
		}
		(*out)[id] = st
		*keys = append(*keys, id)
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("iterate %s: %w", m.String(), err)
	}
	for _, k := range *keys {
		if err := m.Delete(k); err != nil && !isNotFound(err) {
			return fmt.Errorf("clear %s[%d]: %w", m.String(), k, err)
		}
	}
	return nil
}

// ---- 发射 ----

func (p *Probe) emit(w window) error {
	windowS := w.WindowEnd.Sub(w.WindowStart).Seconds()
	if windowS <= 0 {
		windowS = p.interval.Seconds()
	}
	ws := w.WindowStart.UTC().Format(timeLayout)
	we := w.WindowEnd.UTC().Format(timeLayout)

	_ = p.em.EmitSensorRecord("irq.stats", map[string]any{
		"probe":           Name,
		"window_start":    ws,
		"window_end":      we,
		"window_s":        windowS,
		"entries":         w.IrqCounters.Entries,
		"exits":           w.IrqCounters.Exits,
		"exits_no_start":  w.IrqCounters.ExitsNoStart,
		"truncated":       w.IrqCounters.Truncated,
		"out_of_range":    w.IrqCounters.OutOfRange,
		"degraded":        w.Degraded,
	})
	_ = p.em.EmitSensorRecord("wake.stats", map[string]any{
		"probe":          Name,
		"window_start":   ws,
		"window_end":     we,
		"window_s":       windowS,
		"wakeups":        w.WakeCounters.Wakeups,
		"local_wakeups":  w.WakeCounters.LocalWakeups,
		"remote_wakeups": w.WakeCounters.Recorded,
		"no_start":       w.WakeCounters.NoStart,
		"truncated":      w.WakeCounters.Truncated,
		"start_full":     w.WakeCounters.StartFull,
		"migrations":     w.WakeCounters.Migrations,
		"orphans_cleaned": w.OrphansCleaned,
	})

	// 硬中断：按 IRQ 号 Top-K 直方图批次，设备名经 /proc/interrupts 映射。
	for _, id := range topIDs(w.IrqKeys, w.IrqAggs, topK) {
		st := w.IrqAggs[id]
		if histolog.Total(st.Slots) == 0 {
			continue
		}
		histJSON, err := json.Marshal(histolog.HistogramMap(st.Slots))
		if err != nil {
			return err
		}
		labels := map[string]any{
			"quality":      features.QualityValid,
			"agent_id":     p.agentID,
			"irq":          strconv.FormatUint(uint64(id), 10),
			"count":        st.Count,
			"window_start": ws,
			"window_end":   we,
			"window_s":     windowS,
		}
		if dev, ok := p.irqDevice(id); ok {
			labels["device"] = dev
		}
		if err := p.em.EmitHistogramBatch(KindHardIRQ, histJSON, bpfevent.EventOptions{Labels: labels},
			map[string]any{"count": st.Count}); err != nil {
			return err
		}
	}

	// 软中断：按 vec Top-K。
	for _, vec := range topIDs(w.SoftirqKeys, w.SoftirqAggs, topK) {
		st := w.SoftirqAggs[vec]
		if histolog.Total(st.Slots) == 0 {
			continue
		}
		histJSON, err := json.Marshal(histolog.HistogramMap(st.Slots))
		if err != nil {
			return err
		}
		labels := map[string]any{
			"quality":      features.QualityValid,
			"agent_id":     p.agentID,
			"type":         softIRQLabel(vec),
			"vec":          vec,
			"count":        st.Count,
			"window_start": ws,
			"window_end":   we,
			"window_s":     windowS,
		}
		if err := p.em.EmitHistogramBatch(KindSoftIRQ, histJSON, bpfevent.EventOptions{Labels: labels},
			map[string]any{"count": st.Count}); err != nil {
			return err
		}
	}

	// 跨核唤醒延迟直方图。
	if histolog.Total(w.WakeHist) > 0 {
		histJSON, err := json.Marshal(histolog.HistogramMap(w.WakeHist))
		if err != nil {
			return err
		}
		labels := map[string]any{
			"quality":       features.QualityValid,
			"agent_id":      p.agentID,
			"scope":         "remote-wakeup",
			"wakeups":       w.WakeCounters.Wakeups,
			"local_wakeups": w.WakeCounters.LocalWakeups,
			"window_start":  ws,
			"window_end":    we,
			"window_s":      windowS,
		}
		top := topWake(w.WakeProcs, topK)
		if len(top) > 0 {
			labels["top_pid"] = top[0].PID
			labels["top_comm"] = top[0].Comm
			mergeContainerLabels(labels, p.cri, top[0].PID)
		}
		if err := p.em.EmitHistogramBatch(KindWake, histJSON, bpfevent.EventOptions{Labels: labels},
			map[string]any{"top": wakeTopJSON(top)}); err != nil {
			return err
		}
	}

	// CPU 迁移：按进程 Top-K 计数事件（总量在 wake.stats）。
	if w.WakeCounters.Migrations > 0 {
		for _, m := range topMigs(w.Migs, topK) {
			mlabels := map[string]any{
				"quality":      features.QualityValid,
				"agent_id":     p.agentID,
				"pid":          m.PID,
				"comm":         m.Comm,
				"window_start": ws,
				"window_end":   we,
				"window_s":     windowS,
			}
			mergeContainerLabels(mlabels, p.cri, m.PID)
			if err := p.em.EmitEvent(KindMigr, float64(m.Count), bpfevent.EventOptions{
				Labels: mlabels,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// mergeContainerLabels 把 CRI 解析出的容器标签合入 labels（#15 只读富化）。
func mergeContainerLabels(labels map[string]any, r *cri.Resolver, pid uint32) {
	if r == nil {
		return
	}
	if cl := r.Labels(pid); cl != nil {
		for k, v := range cl {
			labels[k] = v
		}
	}
}

// ---- /proc/interrupts：IRQ → 设备名 ----

// parseIRQInterrupts 解析 /proc/interrupts 文本。
// 行形如 "  24:  123  456  PCI-MSI  ...  virtio0-input.0"：
// 取冒号前的数字为 IRQ 号；冒号后的字段跳过每 CPU 计数后，以最后一个
// 非计数 token 作为设备名（内核约定动作列表在行尾）。解析失败返回空表，
// 调用方回退 IRQ 编号（绝不编造设备名）。
func parseIRQInterrupts(text string, numCPU int) map[uint32]string {
	out := map[uint32]string{}
	for _, line := range strings.Split(text, "\n") {
		ci := strings.Index(line, ":")
		if ci <= 0 {
			continue
		}
		irq, err := strconv.ParseUint(strings.TrimSpace(line[:ci]), 10, 32)
		if err != nil {
			continue // NMI/LOC/ERR 等非编号行
		}
		fields := strings.Fields(line[ci+1:])
		if len(fields) == 0 {
			continue
		}
		// 跳过开头的每 CPU 计数列（最多 numCPU 个纯数字）。
		i := 0
		for i < len(fields) && i < numCPU && isAllDigits(fields[i]) {
			i++
		}
		rest := fields[i:]
		if len(rest) == 0 {
			continue
		}
		// 设备名取最后一段（动作列表；如 "virtio0-input.0"）。
		dev := rest[len(rest)-1]
		if dev == "" || isAllDigits(dev) {
			continue // 无设备动作（如纯链路 IRQ）：保留编号回退
		}
		out[uint32(irq)] = dev
	}
	return out
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func (p *Probe) irqDevice(id uint32) (string, bool) {
	p.irqNamesMu.Lock()
	defer p.irqNamesMu.Unlock()
	if name, ok := p.irqNames[id]; ok {
		return name, true
	}
	if len(p.irqNames) == 0 {
		if text, err := p.interrupts(); err == nil {
			// CPU 数量不影响“最后一段”启发式的正确性，取宽裕上界。
			p.irqNames = parseIRQInterrupts(text, 512)
		}
	}
	if name, ok := p.irqNames[id]; ok {
		return name, true
	}
	return "", false
}

// ---- Top-K ----

type wakeTopEntry struct {
	PID     uint32
	Comm    string
	Count   uint64
	TotalNS uint64
	MaxNS   uint64
}

type migTopEntry struct {
	PID   uint32
	Comm  string
	Count uint64
}

func topIDs(keys []uint32, aggs map[uint32]aggStat, k int) []uint32 {
	out := append([]uint32(nil), keys...)
	sort.Slice(out, func(i, j int) bool {
		if aggs[out[i]].Count != aggs[out[j]].Count {
			return aggs[out[i]].Count > aggs[out[j]].Count
		}
		return out[i] < out[j]
	})
	if len(out) > k {
		out = out[:k]
	}
	return out
}

func topWake(m map[uint32]wakeProc, k int) []wakeTopEntry {
	all := make([]wakeTopEntry, 0, len(m))
	for pid, v := range m {
		all = append(all, wakeTopEntry{PID: pid, Comm: v.Comm, Count: v.Count, TotalNS: v.TotalNS, MaxNS: v.MaxNS})
	}
	// #63：按累计延迟排序会被背景进程「count=1 的 ~1e9 ns 慢唤醒极值」压顶——
	// Top-K 正是容器富化的落点（top_pid），必须让真正高频的唤醒者排前面。
	// 改按 count 降序，同 count 再比总延迟（保留原口径为次级键），最后比 pid
	// 保证确定性；**不设最小计数门槛**——不静默截断任何条目（#48 纪律）。
	sort.Slice(all, func(i, j int) bool {
		if all[i].Count != all[j].Count {
			return all[i].Count > all[j].Count
		}
		if all[i].TotalNS != all[j].TotalNS {
			return all[i].TotalNS > all[j].TotalNS
		}
		return all[i].PID < all[j].PID
	})
	if len(all) > k {
		all = all[:k]
	}
	return all
}

func topMigs(m map[uint32]migEntry, k int) []migTopEntry {
	all := make([]migTopEntry, 0, len(m))
	for pid, v := range m {
		all = append(all, migTopEntry{PID: pid, Comm: v.Comm, Count: v.Count})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Count != all[j].Count {
			return all[i].Count > all[j].Count
		}
		return all[i].PID < all[j].PID
	})
	if len(all) > k {
		all = all[:k]
	}
	return all
}

func wakeTopJSON(top []wakeTopEntry) []map[string]any {
	out := make([]map[string]any, 0, len(top))
	for _, t := range top {
		out = append(out, map[string]any{
			"pid": t.PID, "comm": t.Comm,
			"count": t.Count, "total_ns": t.TotalNS, "max_ns": t.MaxNS,
		})
	}
	return out
}

// ---- 小工具 ----

const timeLayout = "2006-01-02T15:04:05Z"

// readProcInterrupts 读取 /proc/interrupts（用户态 IRQ→设备名映射源）。
func readProcInterrupts() (string, error) {
	b, err := os.ReadFile("/proc/interrupts")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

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

func isNotFound(err error) bool {
	return err == ebpf.ErrKeyNotExist || strings.Contains(err.Error(), "key does not exist")
}

func kernelMonotonicNS() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec), nil
}
