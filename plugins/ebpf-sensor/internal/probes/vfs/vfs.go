// Package vfs 实现文件系统与页缓存观测探针（manage-agent#21）。
//
// 采集内容与降级路径：
//   - vfs.read / vfs.write / vfs.fsync 延迟 log2 直方图（µs）与字节数：
//     syscalls:sys_enter/exit_read|write|fsync 配对（pid 键，kind 校验），
//     三对为必备挂载点，缺失则探针 unsupported；
//   - vfs.open：openat（可选）+ openat2（可选，内核 <5.6 自动降级）合并聚合；
//   - fdatasync（可选）并入 fsync 维度；
//   - memory.major_fault：首选 exceptions:page_fault_user（x86，需 error_code
//     字段区分 major/minor，用户态先解析 tracefs format 核对字段偏移再挂载）；
//     缺失时回退 /proc/vmstat 的 pgmajfault 窗口差值（系统级、无 pid 维度，
//     事件带 degraded 标注）；
//   - 慢 fsync 计数：阈值可配（默认 100ms），按进程聚合并计入 Top-K。
//
// 隐私与基数：不读 fd、不采集任何文件路径；仅按进程（tgid/comm）与全局
// 聚合（LRU 4096 进程条目）。文件系统类型/挂载点维度需要 fd→file 解析，
// 本版本不实现（README 诚实说明）。
//
// 事件输出：每窗口按维度发射 vfs.* 直方图批次（value=p99 桶上界近似）与
// memory.major_fault 计数事件（value=窗口计数，Top 进程经 artifact 关联），
// 另有 vfs.stats 本地记录（配对/清扫/降级计数）。
package vfs

//go:generate bash ../../../bpf-generate.sh vfs bpf/vfs_kern.c

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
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
const Name = "vfs_pagefault"

// 聚合维度（与 C 侧 VK_* 严格一致）与契约 kind（单位微秒）。
const (
	KindRead  = "vfs.read"
	KindWrite = "vfs.write"
	KindOpen  = "vfs.open"
	KindFsync = "vfs.fsync"
	KindMajFlt = "memory.major_fault"
)

const (
	vkRead  = 0
	vkWrite = 1
	vkOpen  = 2
	vkFsync = 3
	vkNum   = 4
)

var kindNames = [vkNum]string{vkRead: KindRead, vkWrite: KindWrite, vkOpen: KindOpen, vkFsync: KindFsync}

const (
	defaultInterval        = 15 * time.Second
	defaultSlowFsync       = 100 * time.Millisecond
	defaultSlowFsyncUS     = 100000
	topK                   = 5
	orphanFactor           = 2
)

// Probe 是 VFS/页缓存探针。
type Probe struct {
	em            probes.Emitter
	interval      time.Duration
	slowFsyncUS   uint32
	agentID       string

	// pfMode：major fault 采集路径（Start 时确定）。
	pfMode string // "bpf" | "vmstat-fallback"

	readVMStat  func() (uint64, error)
	lastVMStat  uint64
	pfFallback  bool
	cri         *cri.Resolver // 容器元数据富化（可选，nil = 未启用）

	mu       sync.Mutex
	links    []link.Link
	objs     *vfsObjects
	degraded []string
	closed   bool
}

// New 构造探针；slowFsync 为慢 fsync 阈值（<=0 取默认 100ms）。
func New(em probes.Emitter, interval, slowFsync time.Duration, agentID string) *Probe {
	if interval <= 0 {
		interval = defaultInterval
	}
	if slowFsync <= 0 {
		slowFsync = defaultSlowFsync
	}
	return &Probe{
		em:          em,
		interval:    interval,
		slowFsyncUS: uint32(slowFsync.Microseconds()),
		agentID:     agentID,
		pfMode:      "vmstat-fallback",
		readVMStat:  readProcVMStat,
	}
}

// Name 实现 probes.Probe。
func (p *Probe) Name() string { return Name }

// SetContainerEnricher 注入 CRI 容器元数据富化器（#15；Start 前调用）。
func (p *Probe) SetContainerEnricher(r *cri.Resolver) { p.cri = r }

// SpecForBudget 实现 probes.BudgetSpecProvider（#14 map 内存预算核算）。
func (p *Probe) SpecForBudget() (*ebpf.CollectionSpec, error) { return loadVfs() }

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

// subProbe 描述一个可独立降级的挂载点组。
type subProbe struct {
	enterGroup, enterName string
	enterProg             *ebpf.Program
	exitGroup, exitName   string
	exitProg              *ebpf.Program
	required              bool
}

// Start 实现 probes.Probe。
func (p *Probe) Start(ctx context.Context) error {
	objs := &vfsObjects{}
	if err := loadVfsObjects(objs, nil); err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}
	if err := objs.VfsConfig.Put(uint32(0), p.slowFsyncUS); err != nil {
		_ = objs.Close()
		return fmt.Errorf("set vfs_config: %w", err)
	}

	p.pfMode = "vmstat-fallback"
	if layout, err := pageFaultUserLayout(); err != nil {
		p.degraded = append(p.degraded, "major fault via page_fault_user unavailable: "+err.Error()+" (fallback: /proc/vmstat pgmajfault delta)")
	} else if layout.errOff != 24 || layout.addrOff != 8 {
		p.degraded = append(p.degraded, fmt.Sprintf("major fault via page_fault_user unavailable: unexpected field offsets (address@%d error_code@%d, want 8/24) (fallback: /proc/vmstat pgmajfault delta)", layout.addrOff, layout.errOff))
	} else {
		p.pfMode = "bpf"
	}

	subs := []subProbe{
		{"syscalls", "sys_enter_read", objs.TpReadEnter, "syscalls", "sys_exit_read", objs.TpReadExit, true},
		{"syscalls", "sys_enter_write", objs.TpWriteEnter, "syscalls", "sys_exit_write", objs.TpWriteExit, true},
		{"syscalls", "sys_enter_fsync", objs.TpFsyncEnter, "syscalls", "sys_exit_fsync", objs.TpFsyncExit, true},
		{"syscalls", "sys_enter_openat", objs.TpOpenatEnter, "syscalls", "sys_exit_openat", objs.TpOpenatExit, false},
		{"syscalls", "sys_enter_openat2", objs.TpOpenat2Enter, "syscalls", "sys_exit_openat2", objs.TpOpenat2Exit, false},
		{"syscalls", "sys_enter_fdatasync", objs.TpFdatasyncEnter, "syscalls", "sys_exit_fdatasync", objs.TpFdatasyncExit, false},
	}
	for _, s := range subs {
		if err := p.attachPair(s.enterGroup, s.enterName, s.enterProg, s.exitGroup, s.exitName, s.exitProg); err != nil {
			if s.required {
				_ = objs.Close()
				return fmt.Errorf("attach %s:%s: %w", s.enterGroup, s.enterName, err)
			}
			p.recordDegraded(fmt.Sprintf("attach %s:%s unavailable (%v)", s.enterGroup, s.enterName, err))
			continue
		}
	}

	// Major fault：路径就绪才挂载（可选；缺失走 vmstat 回退）。
	if p.pfMode == "bpf" {
		l, err := link.Tracepoint("exceptions", "page_fault_user", objs.TpPageFaultUser, nil)
		if err != nil {
			p.pfMode = "vmstat-fallback"
			p.degraded = append(p.degraded, "attach exceptions:page_fault_user failed ("+err.Error()+") (fallback: /proc/vmstat pgmajfault delta)")
			if base, err2 := p.readVMStatBase(); err2 == nil {
				p.lastVMStat = base
			}
		} else {
			p.mu.Lock()
			p.links = append(p.links, l)
			p.mu.Unlock()
		}
	} else if base, err := p.readVMStatBase(); err == nil {
		p.lastVMStat = base
	}

	p.mu.Lock()
	p.objs = objs
	p.mu.Unlock()

	go p.run(ctx)
	return nil
}

func (p *Probe) readVMStatBase() (uint64, error) {
	v, err := p.readVMStat()
	if err != nil {
		return 0, err
	}
	return v, nil
}

// attachPair 挂载 enter/exit 程序对。
func (p *Probe) attachPair(eGroup, eName string, eProg *ebpf.Program, xGroup, xName string, xProg *ebpf.Program) error {
	le, err := link.Tracepoint(eGroup, eName, eProg, nil)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.links = append(p.links, le)
	p.mu.Unlock()
	lx, err := link.Tracepoint(xGroup, xName, xProg, nil)
	if err != nil {
		_ = le.Close()
		return err
	}
	p.mu.Lock()
	p.links = append(p.links, lx)
	p.mu.Unlock()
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
		return fmt.Errorf("close vfs probe: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (p *Probe) recordDegraded(reason string) {
	p.mu.Lock()
	p.degraded = append(p.degraded, reason)
	p.mu.Unlock()
	_ = p.em.EmitSensorRecord("probe.status", map[string]any{
		"probe": Name, "phase": "degraded", "reason": reason,
	})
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

type kindStat struct {
	Slots []uint64
	Count uint64
	Bytes uint64
}

type procAgg struct {
	Comm    string
	Count   [vkNum]uint64
	TotalNS [vkNum]uint64
	MaxNS   [vkNum]uint64
}

type namedCount struct {
	PID   uint32
	Comm  string
	Value uint64
}

type window struct {
	WindowStart, WindowEnd time.Time

	Kinds    [vkNum]kindStat
	Counters aggregatedCounters

	Procs    map[uint32]procAgg
	ProcKeys []uint32

	SlowFsync    map[uint32]namedCount
	SlowFsyncSum uint64
	PF           map[uint32]namedCount
	PFKeys       []uint32
	PFTotal      uint64

	// vmstat 回退路径：窗口差值（系统级，无 pid 维度）。
	PFFallbackDelta uint64
	PFFallback      bool

	OrphanPIDs     []uint32
	OrphansCleaned uint64
}

type aggregatedCounters struct {
	Begins       uint64
	ExitsNoBegin uint64
	KindMismatch uint64
	StartFull    uint64
	MajorFaults  uint64
	PFSeen       uint64
}

func newWindow() window {
	return window{Procs: map[uint32]procAgg{}, SlowFsync: map[uint32]namedCount{}, PF: map[uint32]namedCount{}}
}

// topByValue 返回按 Value 降序的前 k 个命名计数。
func topByValue(m map[uint32]namedCount, k int) []namedCount {
	all := make([]namedCount, 0, len(m))
	for pid, v := range m {
		all = append(all, namedCount{PID: pid, Comm: v.Comm, Value: v.Value})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Value != all[j].Value {
			return all[i].Value > all[j].Value
		}
		return all[i].PID < all[j].PID
	})
	if len(all) > k {
		all = all[:k]
	}
	return all
}

// topProcsForKind 返回某维度按累计耗时降序的前 k 个进程。
func topProcsForKind(m map[uint32]procAgg, kind int, k int) []namedCount {
	all := make([]namedCount, 0, len(m))
	for pid, v := range m {
		if v.Count[kind] == 0 {
			continue
		}
		all = append(all, namedCount{PID: pid, Comm: v.Comm, Value: v.TotalNS[kind]})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Value != all[j].Value {
			return all[i].Value > all[j].Value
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

	// 每维度全局聚合（percpu array 逐 key 读取清零）。
	for kind := 0; kind < vkNum; kind++ {
		var perCPU []vfsVfsKindAgg
		if err := objs.KindStats.Lookup(uint32(kind), &perCPU); err != nil {
			return w, fmt.Errorf("lookup kind_stats[%d]: %w", kind, err)
		}
		w.Kinds[kind].Slots = make([]uint64, histolog.MaxSlots)
		for _, a := range perCPU {
			for i := 0; i < histolog.MaxSlots && i < len(a.Slots); i++ {
				w.Kinds[kind].Slots[i] += a.Slots[i]
			}
			w.Kinds[kind].Count += a.Count
			w.Kinds[kind].Bytes += a.Bytes
		}
		zero := make([]vfsVfsKindAgg, len(perCPU))
		if err := objs.KindStats.Put(uint32(kind), zero); err != nil {
			return w, fmt.Errorf("reset kind_stats[%d]: %w", kind, err)
		}
	}

	// 计数器。
	var perCPUCnt []vfsVfsCounters
	if err := objs.VfsCounters.Lookup(uint32(0), &perCPUCnt); err != nil {
		return w, fmt.Errorf("lookup vfs_counters: %w", err)
	}
	for _, c := range perCPUCnt {
		w.Counters.Begins += c.Begins
		w.Counters.ExitsNoBegin += c.ExitsNoBegin
		w.Counters.KindMismatch += c.KindMismatch
		w.Counters.StartFull += c.StartFull
		w.Counters.MajorFaults += c.MajorFaults
		w.Counters.PFSeen += c.PfSeen
	}
	zeroC := make([]vfsVfsCounters, len(perCPUCnt))
	if err := objs.VfsCounters.Put(uint32(0), zeroC); err != nil {
		return w, fmt.Errorf("reset vfs_counters: %w", err)
	}

	// 进程级聚合快照并清空（LRU 逐 key 删除）。
	var tgid uint32
	var ps vfsVfsProc
	iter := objs.VfsProc.Iterate()
	for iter.Next(&tgid, &ps) {
		pa := procAgg{Comm: commString(ps.Comm)}
		for k := 0; k < vkNum; k++ {
			pa.Count[k], pa.TotalNS[k], pa.MaxNS[k] = ps.Count[k], ps.TotalNs[k], ps.MaxNs[k]
		}
		w.Procs[tgid] = pa
		w.ProcKeys = append(w.ProcKeys, tgid)
	}
	if err := iter.Err(); err != nil {
		return w, fmt.Errorf("iterate vfs_proc: %w", err)
	}
	for _, k := range w.ProcKeys {
		if err := objs.VfsProc.Delete(k); err != nil && !isNotFound(err) {
			return w, fmt.Errorf("clear vfs_proc[%d]: %w", k, err)
		}
	}

	// 慢 fsync 快照清零。
	var sid uint32
	var fs vfsFsyncSlow
	iterSlow := objs.FsyncSlow.Iterate()
	for iterSlow.Next(&sid, &fs) {
		w.SlowFsync[sid] = namedCount{Comm: commString(fs.Comm), Value: fs.Count}
		w.SlowFsyncSum += fs.Count
	}
	if err := iterSlow.Err(); err != nil {
		return w, fmt.Errorf("iterate fsync_slow: %w", err)
	}
	for k := range w.SlowFsync {
		if err := objs.FsyncSlow.Delete(k); err != nil && !isNotFound(err) {
			return w, fmt.Errorf("clear fsync_slow[%d]: %w", k, err)
		}
	}

	// major fault 进程级快照清零。
	var pid uint32
	var pf vfsPfProc
	iterPF := objs.PfProc.Iterate()
	for iterPF.Next(&pid, &pf) {
		w.PF[pid] = namedCount{Comm: commString(pf.Comm), Value: pf.Count}
		w.PFTotal += pf.Count
		w.PFKeys = append(w.PFKeys, pid)
	}
	if err := iterPF.Err(); err != nil {
		return w, fmt.Errorf("iterate pf_proc: %w", err)
	}
	for _, k := range w.PFKeys {
		if err := objs.PfProc.Delete(k); err != nil && !isNotFound(err) {
			return w, fmt.Errorf("clear pf_proc[%d]: %w", k, err)
		}
	}

	// 孤儿 start 快照清扫（TTL 2×窗口）。
	mono, err := kernelMonotonicNS()
	if err != nil {
		return w, fmt.Errorf("read CLOCK_MONOTONIC: %w", err)
	}
	var cutoff uint64
	if mono > uint64(orphanFactor)*uint64(p.interval.Nanoseconds()) {
		cutoff = mono - uint64(orphanFactor)*uint64(p.interval.Nanoseconds())
	}
	var sid2 uint32
	var st vfsVfsStart
	sweep := objs.VfsStart.Iterate()
	for sweep.Next(&sid2, &st) {
		if cutoff > 0 && st.Ts < cutoff {
			w.OrphanPIDs = append(w.OrphanPIDs, sid2)
		}
	}
	if err := sweep.Err(); err != nil {
		return w, fmt.Errorf("iterate vfs_start: %w", err)
	}
	for _, k := range w.OrphanPIDs {
		if err := objs.VfsStart.Delete(k); err != nil && !isNotFound(err) {
			return w, fmt.Errorf("clear orphan vfs_start[%d]: %w", k, err)
		}
	}
	w.OrphansCleaned = uint64(len(w.OrphanPIDs))

	// major fault 回退路径：/proc/vmstat pgmajfault 差值。
	p.mu.Lock()
	fallback := p.pfMode == "vmstat-fallback"
	p.mu.Unlock()
	w.PFFallback = fallback
	if fallback {
		cur, err := p.readVMStat()
		if err == nil {
			if cur >= p.lastVMStat {
				w.PFFallbackDelta = cur - p.lastVMStat
			}
			p.lastVMStat = cur
		}
	}
	return w, nil
}

// ---- 发射 ----

func (p *Probe) emit(w window) error {
	windowS := w.WindowEnd.Sub(w.WindowStart).Seconds()
	if windowS <= 0 {
		windowS = p.interval.Seconds()
	}
	ws := w.WindowStart.UTC().Format(timeLayout)
	we := w.WindowEnd.UTC().Format(timeLayout)

	p.mu.Lock()
	degraded := append([]string(nil), p.degraded...)
	p.mu.Unlock()

	_ = p.em.EmitSensorRecord("vfs.stats", map[string]any{
		"probe":            Name,
		"window_start":     ws,
		"window_end":       we,
		"window_s":         windowS,
		"begins":           w.Counters.Begins,
		"exits_no_begin":   w.Counters.ExitsNoBegin,
		"kind_mismatch":    w.Counters.KindMismatch,
		"start_full":       w.Counters.StartFull,
		"orphans_cleaned":  w.OrphansCleaned,
		"slow_fsync":       w.SlowFsyncSum,
		"major_faults":     w.PFTotal,
		"major_fault_mode": pfModeLabel(w.PFFallback),
		"vmstat_delta":     w.PFFallbackDelta,
		"degraded":         degraded,
	})

	for kind := 0; kind < vkNum; kind++ {
		if histolog.Total(w.Kinds[kind].Slots) == 0 {
			continue
		}
		histJSON, err := json.Marshal(histolog.HistogramMap(w.Kinds[kind].Slots))
		if err != nil {
			return err
		}
		labels := map[string]any{
			"quality":      features.QualityValid,
			"agent_id":     p.agentID,
			"window_start": ws,
			"window_end":   we,
			"window_s":     windowS,
			"count":        w.Kinds[kind].Count,
			"bytes":        w.Kinds[kind].Bytes,
		}
		if kind == vkFsync {
			labels["slow_fsync"] = w.SlowFsyncSum
		}
		extra := map[string]any{"count": w.Kinds[kind].Count, "bytes": w.Kinds[kind].Bytes}
		if kind == vkFsync && len(w.SlowFsync) > 0 {
			extra["slow_fsync_top"] = topJSON(topByValue(w.SlowFsync, topK))
		}
		top := topProcsForKind(w.Procs, kind, topK)
		if len(top) > 0 {
			labels["top_pid"] = top[0].PID
			labels["top_comm"] = top[0].Comm
			extra["top"] = topJSON(top)
		}
		if err := p.em.EmitHistogramBatch(kindNames[kind], histJSON, bpfevent.EventOptions{Labels: labels}, extra); err != nil {
			return err
		}
	}

	// memory.major_fault：BPF 路径（含 pid Top-K）或 vmstat 回退（degraded 标注）。
	if w.PFFallback {
		if w.PFFallbackDelta == 0 {
			return nil
		}
		return p.em.EmitEventArtifactBatch(KindMajFlt, float64(w.PFFallbackDelta), bpfevent.EventOptions{
			Labels: map[string]any{
				"quality":      features.QualityValid,
				"agent_id":     p.agentID,
				"degraded":     true,
				"source":       "proc-vmstat",
				"window_start": ws,
				"window_end":   we,
				"window_s":     windowS,
			},
		}, "major_faults", map[string]any{
			"mode": "vmstat-fallback",
			"note": "per-pid attribution unavailable on this kernel; system-wide pgmajfault delta",
		})
	}
	if w.PFTotal == 0 {
		return nil
	}
	labels := map[string]any{
		"quality":      features.QualityValid,
		"agent_id":     p.agentID,
		"window_start": ws,
		"window_end":   we,
		"window_s":     windowS,
	}
	if top := topByValue(w.PF, topK); len(top) > 0 {
		labels["top_pid"] = top[0].PID
		labels["top_comm"] = top[0].Comm
		mergeContainerLabels(labels, p.cri, top[0].PID)
	}
	return p.em.EmitEventArtifactBatch(KindMajFlt, float64(w.PFTotal), bpfevent.EventOptions{Labels: labels},
		"major_faults", map[string]any{"mode": "page_fault_user", "top": topJSON(topByValue(w.PF, topK))})
}

func pfModeLabel(fallback bool) string {
	if fallback {
		return "vmstat-fallback"
	}
	return "page_fault_user"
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

func topJSON(top []namedCount) []map[string]any {
	out := make([]map[string]any, 0, len(top))
	for _, t := range top {
		out = append(out, map[string]any{"pid": t.PID, "comm": t.Comm, "value": t.Value})
	}
	return out
}

// ---- page_fault_user 布局核对 ----

// pfLayout 是从 tracefs format 解析出的字段偏移。
type pfLayout struct {
	addrOff int
	errOff  int
	hasErr  bool
}

var (
	reFieldAddress = regexp.MustCompile(`field:(?:unsigned long|u64|__u64) address;\s*offset:(\d+);`)
	reFieldErrCode = regexp.MustCompile(`field:(?:unsigned long|u64|__u64) error_code;\s*offset:(\d+);`)
)

// pageFaultUserLayout 读取 tracefs format 核对 C 侧固定偏移假设。
// tracepoint 不存在（非 x86）或 format 不可读时返回错误。
func pageFaultUserLayout() (pfLayout, error) {
	text := readTracefsFile("events/exceptions/page_fault_user/format")
	if text == "" {
		return pfLayout{}, fmt.Errorf("tracepoint format unavailable (non-x86 or tracefs not mounted)")
	}
	m := reFieldAddress.FindStringSubmatch(text)
	if m == nil {
		return pfLayout{}, fmt.Errorf("address field not found in page_fault_user format")
	}
	addrOff, err := strconv.Atoi(m[1])
	if err != nil {
		return pfLayout{}, fmt.Errorf("bad address offset: %w", err)
	}
	out := pfLayout{addrOff: addrOff, errOff: -1}
	if me := reFieldErrCode.FindStringSubmatch(text); me != nil {
		errOff, err := strconv.Atoi(me[1])
		if err != nil {
			return out, fmt.Errorf("bad error_code offset: %w", err)
		}
		out.errOff, out.hasErr = errOff, true
	}
	return out, nil
}

// ---- /proc/vmstat 回退 ----

// readProcVMStat 读取 /proc/vmstat 的 pgmajfault 累计值。
func readProcVMStat() (uint64, error) {
	f, err := os.Open("/proc/vmstat")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && fields[0] == "pgmajfault" {
			v, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return 0, err
			}
			return v, nil
		}
	}
	return 0, fmt.Errorf("pgmajfault not found in /proc/vmstat")
}

// ---- 小工具 ----

const timeLayout = "2006-01-02T15:04:05Z"

// readTracefsFile 读取 tracefs 相对路径；包级变量以便单测注入。
var readTracefsFile = func(rel string) string {
	for _, base := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		b, err := os.ReadFile(base + "/" + rel)
		if err == nil {
			return string(b)
		}
	}
	return ""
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
