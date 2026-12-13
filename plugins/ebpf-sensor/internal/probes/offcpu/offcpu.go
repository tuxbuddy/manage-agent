// Package offcpu 实现 Off-CPU 时间观测探针（manage-agent#16 Off-CPU 部分）。
//
// sched:sched_switch 配对：prev_state != 0（真切出——睡眠/锁等待/IO 等待/
// 内存回收等待）记切出时刻，切回时计算时长；被抢占不计（排队延迟归 #10
// runqlat）。仅超阈值（默认 10ms 可配）样本计入全局 ns 直方图与进程级
// Top-K（LRU 4096）；孤儿切出快照由 2×窗口用户态清扫兜底。
//
// 降级：本探针无 BTF / 事件通道依赖；缺失仅影响自身。
//
// 输出边界（诚实）：bpf-event/v1 尚无 offcpu kind（kind 扩展须走 #19 流程
// 与 system-monitor 对齐），本探针仅输出 offcpu.stats / offcpu.top 本地
// 记录，不伪造契约事件。内核阻塞栈（等待原因区分）需要 BTF + stack trace，
// 本版本不实现。
package offcpu

//go:generate bash ../../../bpf-generate.sh offcpu bpf/offcpu_kern.c

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/histolog"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
)

// Name 是探针标识。
const Name = "offcpu"

const (
	defaultInterval     = 15 * time.Second
	defaultThreshold    = 10 * time.Millisecond
	topK                = 10
	orphanFactor        = 2
)

// Probe 是 Off-CPU 探针。
type Probe struct {
	em         probes.Emitter
	interval   time.Duration
	threshold  time.Duration
	agentID    string
	cri        interface{ Labels(uint32) map[string]any } // 可选富化（避免包依赖环，见 SetContainerEnricher）

	mu       sync.Mutex
	links    []link.Link
	objs     *offcpuObjects
	degraded []string
	closed   bool
}

// New 构造探针；threshold 为计入阈值（<=0 取默认 10ms）。
func New(em probes.Emitter, interval, threshold time.Duration, agentID string) *Probe {
	if interval <= 0 {
		interval = defaultInterval
	}
	if threshold <= 0 {
		threshold = defaultThreshold
	}
	return &Probe{em: em, interval: interval, threshold: threshold, agentID: agentID}
}

// SetContainerEnricher 注入 CRI 富化器（#15；Start 前调用）。
// 参数类型为最小接口（Labels），避免探针包直接依赖 cri 包的实现细节。
func (p *Probe) SetContainerEnricher(r interface{ Labels(uint32) map[string]any }) {
	p.cri = r
}

// Name 实现 probes.Probe。
func (p *Probe) Name() string { return Name }

// Check 实现 probes.Probe。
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

// SpecForBudget 实现 probes.BudgetSpecProvider（#14）。
func (p *Probe) SpecForBudget() (*ebpf.CollectionSpec, error) { return loadOffcpu() }

// Start 实现 probes.Probe。
func (p *Probe) Start(ctx context.Context) error {
	objs := &offcpuObjects{}
	if err := loadOffcpuObjects(objs, nil); err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}
	if err := objs.OffcpuConfig.Put(uint32(0), uint64(p.threshold.Nanoseconds())); err != nil {
		_ = objs.Close()
		return fmt.Errorf("set offcpu_config: %w", err)
	}
	for _, tp := range []struct{ group, name string }{
		{"sched", "sched_switch"},
	} {
		l, err := link.Tracepoint(tp.group, tp.name, objs.TpSwitch, nil)
		if err != nil {
			_ = objs.Close()
			return fmt.Errorf("attach %s:%s: %w", tp.group, tp.name, err)
		}
		p.mu.Lock()
		p.links = append(p.links, l)
		p.mu.Unlock()
	}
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
		return fmt.Errorf("close offcpu probe: %s", strings.Join(errs, "; "))
	}
	return nil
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
			p.emit(w)
		}
	}
}

// ---- 数据形态（纯结构，供单测） ----

type procOff struct {
	Comm    string
	Count   uint64
	TotalNS uint64
	MaxNS   uint64
}

type offTop struct {
	PID     uint32
	Comm    string
	Count   uint64
	TotalNS uint64
	MaxNS   uint64
}

type window struct {
	WindowStart, WindowEnd time.Time

	Hist      []uint64
	SwitchOut uint64
	SwitchIn  uint64
	InNoStart uint64
	StartFull uint64
	Counted   uint64
	Preempt   uint64

	Procs    map[uint32]procOff
	ProcKeys []uint32
	Top      []offTop

	OrphanPIDs     []uint32
	OrphansCleaned uint64

	Degraded []string
}

func newWindow() window {
	return window{Procs: map[uint32]procOff{}, Hist: make([]uint64, histolog.MaxSlots)}
}

// topOff 按累计 off-cpu 时长降序取前 k。
func topOff(m map[uint32]procOff, k int) []offTop {
	if k <= 0 {
		return nil
	}
	all := make([]offTop, 0, len(m))
	for pid, v := range m {
		all = append(all, offTop{PID: pid, Comm: v.Comm, Count: v.Count, TotalNS: v.TotalNS, MaxNS: v.MaxNS})
	}
	sort.Slice(all, func(i, j int) bool {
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

	var perCPUHist []offcpuOffcpuHist
	if err := objs.OffcpuHist.Lookup(uint32(0), &perCPUHist); err != nil {
		return w, fmt.Errorf("lookup offcpu_hist: %w", err)
	}
	for _, h := range perCPUHist {
		for i := 0; i < histolog.MaxSlots && i < len(h.Slots); i++ {
			w.Hist[i] += h.Slots[i]
		}
	}
	zeroH := make([]offcpuOffcpuHist, len(perCPUHist))
	if err := objs.OffcpuHist.Put(uint32(0), zeroH); err != nil {
		return w, fmt.Errorf("reset offcpu_hist: %w", err)
	}

	var perCPUCnt []offcpuOffcpuCounters
	if err := objs.OffcpuCounters.Lookup(uint32(0), &perCPUCnt); err != nil {
		return w, fmt.Errorf("lookup offcpu_counters: %w", err)
	}
	for _, c := range perCPUCnt {
		w.SwitchOut += c.SwitchOut
		w.SwitchIn += c.SwitchIn
		w.InNoStart += c.InNoStart
		w.StartFull += c.StartFull
		w.Counted += c.Counted
		w.Preempt += c.Preempt
	}
	zeroC := make([]offcpuOffcpuCounters, len(perCPUCnt))
	if err := objs.OffcpuCounters.Put(uint32(0), zeroC); err != nil {
		return w, fmt.Errorf("reset offcpu_counters: %w", err)
	}

	var pid uint32
	var po offcpuOffcpuProc
	iter := objs.OffcpuProc.Iterate()
	for iter.Next(&pid, &po) {
		w.Procs[pid] = procOff{Comm: commString(po.Comm), Count: po.Count, TotalNS: po.TotalNs, MaxNS: po.MaxNs}
		w.ProcKeys = append(w.ProcKeys, pid)
	}
	if err := iter.Err(); err != nil {
		return w, fmt.Errorf("iterate offcpu_proc: %w", err)
	}
	for _, k := range w.ProcKeys {
		if err := objs.OffcpuProc.Delete(k); err != nil && !isNotFound(err) {
			return w, fmt.Errorf("clear offcpu_proc[%d]: %w", k, err)
		}
	}
	w.Top = topOff(w.Procs, topK)

	// 孤儿切出快照清扫（TTL 2×窗口）。
	mono, err := kernelMonotonicNS()
	if err != nil {
		return w, fmt.Errorf("read CLOCK_MONOTONIC: %w", err)
	}
	var cutoff uint64
	if mono > uint64(orphanFactor)*uint64(p.interval.Nanoseconds()) {
		cutoff = mono - uint64(orphanFactor)*uint64(p.interval.Nanoseconds())
	}
	var ts uint64
	sweep := objs.OffcpuStart.Iterate()
	for sweep.Next(&pid, &ts) {
		if cutoff > 0 && ts < cutoff {
			w.OrphanPIDs = append(w.OrphanPIDs, pid)
		}
	}
	if err := sweep.Err(); err != nil {
		return w, fmt.Errorf("iterate offcpu_start: %w", err)
	}
	for _, k := range w.OrphanPIDs {
		if err := objs.OffcpuStart.Delete(k); err != nil && !isNotFound(err) {
			return w, fmt.Errorf("clear orphan offcpu_start[%d]: %w", k, err)
		}
	}
	w.OrphansCleaned = uint64(len(w.OrphanPIDs))
	return w, nil
}

// ---- 发射（仅本地记录；bpf-event/v1 尚无 offcpu kind，见包注释） ----

func (p *Probe) emit(w window) {
	windowS := w.WindowEnd.Sub(w.WindowStart).Seconds()
	if windowS <= 0 {
		windowS = p.interval.Seconds()
	}
	_ = p.em.EmitSensorRecord("offcpu.stats", map[string]any{
		"probe":           Name,
		"window_start":    w.WindowStart.UTC().Format(timeLayout),
		"window_end":      w.WindowEnd.UTC().Format(timeLayout),
		"window_s":        windowS,
		"threshold_ms":    p.threshold.Seconds() * 1000,
		"switch_out":      w.SwitchOut,
		"switch_in":       w.SwitchIn,
		"in_no_start":     w.InNoStart,
		"start_full":      w.StartFull,
		"counted":         w.Counted,
		"preempt":         w.Preempt,
		"orphans_cleaned": w.OrphansCleaned,
		"degraded":        w.Degraded,
	})
	if len(w.Top) == 0 {
		return
	}
	top := make([]map[string]any, 0, len(w.Top))
	for _, t := range w.Top {
		entry := map[string]any{
			"pid": t.PID, "comm": t.Comm,
			"count": t.Count, "total_ns": t.TotalNS, "max_ns": t.MaxNS,
		}
		if p.cri != nil {
			if cl := p.cri.Labels(t.PID); cl != nil {
				for k, v := range cl {
					entry[k] = v
				}
			}
		}
		top = append(top, entry)
	}
	_ = p.em.EmitSensorRecord("offcpu.top", map[string]any{
		"probe":        Name,
		"window_start": w.WindowStart.UTC().Format(timeLayout),
		"window_end":   w.WindowEnd.UTC().Format(timeLayout),
		"window_s":     windowS,
		"counted":      w.Counted,
		"top":          top,
	})
}

// ---- 小工具 ----

const timeLayout = "2006-01-02T15:04:05Z"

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
