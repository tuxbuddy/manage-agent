// Package vfs 实现文件系统与页缓存观测探针（manage-agent#21）。
//
// 采集内容与降级路径：
//   - vfs.read / vfs.write / vfs.fsync 延迟 log2 直方图（µs）与字节数：
//     syscalls:sys_enter/exit_read|write|fsync 配对（pid 键，kind 校验），
//     三对为必备挂载点，缺失则探针 unsupported；
//   - vfs.open：openat（可选）+ openat2（可选，内核 <5.6 自动降级）合并聚合；
//   - fdatasync（可选）并入 fsync 维度；
//   - memory.major_fault（#47 语义修正）：唯一口径 = /proc/vmstat pgmajfault
//     窗口差值（系统级、无 pid 维度，事件标 degraded + source=proc-vmstat）。
//     major = handle_mm_fault 返回 VM_FAULT_MAJOR（本轮真正读盘），4.19→6.8
//     没有任何 tracepoint 携带该结果——x86 exceptions:page_fault_user 对全部
//     用户缺页触发，error_code 只区分 not-present/protection（bit0）与读写
//     （bit1），major/minor 不可区分；arm64 连页故障 tracepoint 都没有
//     （arch/arm64/mm/fault.c 无 trace_*）。跨架构口径：x86_64 =
//     tracepoint+vmstat（多一个 memory.user_faults 本地归因记录），
//     arm64/其他 = 仅 vmstat（major 口径完全一致）；
//   - exceptions:page_fault_user（x86 可选）降级为本地记录 page_faults：
//     全部用户缺页（major+minor 混合）的进程 Top-K 归因，绝不冒充 major；
//   - 慢 fsync 计数：阈值可配（默认 100ms），按进程聚合并计入 Top-K。
//
// 隐私与基数：不读 fd、不采集任何文件路径；仅按进程（tgid/comm）与全局
// 聚合（LRU 4096 进程条目）。文件系统类型/挂载点维度需要 fd→file 解析，
// 本版本不实现（README 诚实说明）。缺页 tracepoint 不读地址字段。
//
// 事件输出：每窗口按维度发射 vfs.* 直方图批次（value=p99 桶上界近似）与
// memory.major_fault 计数事件（value=窗口 pgmajfault 差值），
// 另有 vfs.stats / page_faults 本地记录（配对/清扫/降级计数）。窗口按
// [上次读取, 本次读取] 首尾相接推进（差值链与标签同源），停止时先冲刷
// 末窗再拆资源；vfs.stats 携带 vmstat_base（Start 基线）供对账把分母
// 对齐到探针存活期（V0→Start 段是传感器自身冷启动，探针尚不存在）。
package vfs

//go:generate bash ../../../bpf-generate.sh vfs bpf/vfs_kern.c

import (
	"bufio"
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
const Name = "vfs_pagefault"

// 聚合维度（与 C 侧 VK_* 严格一致）与契约 kind（单位微秒）。
const (
	KindRead   = "vfs.read"
	KindWrite  = "vfs.write"
	KindOpen   = "vfs.open"
	KindFsync  = "vfs.fsync"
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
	defaultInterval    = 15 * time.Second
	defaultSlowFsync   = 100 * time.Millisecond
	defaultSlowFsyncUS = 100000
	topK               = 5
	orphanFactor       = 2
)

// Probe 是 VFS/页缓存探针。
type Probe struct {
	em          probes.Emitter
	interval    time.Duration
	slowFsyncUS uint32
	agentID     string

	// pfTrace：exceptions:page_fault_user 是否挂载成功（Start 时确定）。
	// #47 后它只提供用户缺页（major+minor 混合）的进程归因本地记录，
	// 不参与 memory.major_fault 口径。
	pfTrace bool

	readVMStat func() (uint64, error)
	lastVMStat uint64
	// vmstatBase：Start 时（或首个成功读取补立）的 pgmajfault 基线值——
	// 窗口对账的锚点，随 vfs.stats.vmstat_base 暴露给对账脚本，使分母
	// 精确对齐探针存活期（剔除 V0→Start 段传感器自身冷启动 major）。
	vmstatBase   uint64
	vmstatBaseOK bool
	cri          *cri.Resolver // 容器元数据富化（可选，nil = 未启用）

	mu       sync.Mutex
	links    []link.Link
	objs     *vfsObjects
	degraded []string
	closed   bool
	// stopCh 由 Close 关闭，驱动 run 循环退出并做末窗 flush；
	// runDone 在 run 循环（含末窗 flush）退出时关闭，Close 先等它再拆资源，
	// 保证末窗数据落盘与 BPF 拆除不并发。
	stopCh  chan struct{}
	runDone chan struct{}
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

	// 用户缺页 tracepoint（可选，x86）：#47 后仅提供 memory.user_faults
	// 归因本地记录，不参与 major 口径；缺失显式降级可见。
	if l, err := link.Tracepoint("exceptions", "page_fault_user", objs.TpPageFaultUser, nil); err != nil {
		p.recordDegraded("attach exceptions:page_fault_user unavailable (" + err.Error() +
			"): memory.user_faults 归因记录缺失（memory.major_fault 口径不受影响，仍为 /proc/vmstat pgmajfault 差值）")
	} else {
		p.mu.Lock()
		p.links = append(p.links, l)
		p.pfTrace = true
		p.mu.Unlock()
	}

	// /proc/vmstat 基线：#47 后 major 口径唯一来源，与 tracepoint 可用性无关。
	// 基线必须在 Start 返回前建立（首个窗口从这里起差），否则 V0→首读之间的
	// 事件会掉出所有窗口；建立失败时绝不拿累计值冒充差值，由首个成功读取补立
	// 基线（vmstatWindowDelta 内处理）。
	if base, err := p.readVMStatBase(); err == nil {
		p.mu.Lock()
		p.lastVMStat = base
		p.vmstatBase = base
		p.vmstatBaseOK = true
		p.mu.Unlock()
	} else {
		p.recordDegraded("read /proc/vmstat pgmajfault at start failed: " + err.Error() +
			"（memory.major_fault 将缺数，逐窗 probe.status 上报）")
	}

	p.mu.Lock()
	p.objs = objs
	p.stopCh = make(chan struct{})
	p.runDone = make(chan struct{})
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

// Close 实现 probes.Probe（幂等）。先关 stopCh 让 run 循环做末窗 flush 并
// 退出（等 runDone），再拆 BPF 资源——末窗数据落盘与 map 拆除绝不并发。
func (p *Probe) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	stop, done := p.stopCh, p.runDone
	p.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	if done != nil {
		<-done // 等末窗 flush 完成（run 循环退出）
	}

	p.mu.Lock()
	defer p.mu.Unlock()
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
	defer close(p.runDone)
	t := time.NewTicker(p.interval)
	defer t.Stop()
	// prev：上一个窗口右沿（初值 = 探针启动时刻）。窗口按 [prev, now] 首尾
	// 相接推进，vmstat 差值链与窗口标签同源；采集失败不推进 prev（差值链由
	// vmstatWindowDelta 的基线不前进保证，失败期并入下一窗，不丢事件）。
	prev := time.Now()
	for {
		select {
		case <-ctx.Done():
			p.flushFinal(prev)
			return
		case <-p.stopCh:
			p.flushFinal(prev)
			return
		case now := <-t.C:
			w, err := p.collect(prev, now)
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
			prev = now
		}
	}
}

// flushFinal 停止前冲刷末窗 [prev, now]：把最后一个 tick 到停探针之间的
// 事件纳入发射（否则该段 pgmajfault 只在对账分母里、不在任何窗口里）。
// Close 会先等 run 循环（含本函数）退出再拆 BPF 资源，故此处读 map 安全。
func (p *Probe) flushFinal(prev time.Time) {
	w, err := p.collect(prev, time.Now())
	if err != nil {
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe": Name, "phase": "collect-error", "reason": "final flush: " + err.Error(),
		})
		return
	}
	if err := p.emit(w); err != nil {
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe": Name, "phase": "emit-error", "reason": "final flush: " + err.Error(),
		})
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
	PF           map[uint32]namedCount // tracepoint 用户缺页进程归因（major+minor 混合）
	PFKeys       []uint32

	// UserFaults：tracepoint 用户缺页总数（major+minor 混合，#47 本地记录）。
	UserFaults    uint64
	PFTraceActive bool

	// MajFltDelta：pgmajfault 窗口差值——memory.major_fault 唯一口径（#47）。
	MajFltDelta   uint64
	MajFltDeltaOK bool

	OrphanPIDs     []uint32
	OrphansCleaned uint64
}

type aggregatedCounters struct {
	Begins       uint64
	ExitsNoBegin uint64
	KindMismatch uint64
	StartFull    uint64
	UserFaults   uint64 // page_fault_user 事件（major+minor 混合）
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

func (p *Probe) collect(wStart, wEnd time.Time) (window, error) {
	p.mu.Lock()
	objs := p.objs
	p.mu.Unlock()
	if objs == nil {
		return newWindow(), fmt.Errorf("probe not started")
	}
	w := newWindow()
	w.WindowStart = wStart
	w.WindowEnd = wEnd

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
		w.UserFaults += c.UserFaults
	}
	zeroC := make([]vfsVfsCounters, len(perCPUCnt))
	if err := objs.VfsCounters.Put(uint32(0), zeroC); err != nil {
		return w, fmt.Errorf("reset vfs_counters: %w", err)
	}

	// 进程级聚合快照并清空：优先批量查删（#52 第二轮），不可用回退逐键。
	var tgid uint32
	procDrained, err := probes.DrainBatch(objs.VfsProc, func(k uint32, ps vfsVfsProc) error {
		pa := procAgg{Comm: commString(ps.Comm)}
		for i := 0; i < vkNum; i++ {
			pa.Count[i], pa.TotalNS[i], pa.MaxNS[i] = ps.Count[i], ps.TotalNs[i], ps.MaxNs[i]
		}
		w.Procs[k] = pa
		w.ProcKeys = append(w.ProcKeys, k)
		return nil
	})
	if err != nil {
		return w, fmt.Errorf("clear vfs_proc: %w", err)
	}
	if !procDrained {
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
	}

	// 慢 fsync 快照清零。
	var sid uint32
	slowDrained, err := probes.DrainBatch(objs.FsyncSlow, func(k uint32, fs vfsFsyncSlow) error {
		w.SlowFsync[k] = namedCount{Comm: commString(fs.Comm), Value: fs.Count}
		w.SlowFsyncSum += fs.Count
		return nil
	})
	if err != nil {
		return w, fmt.Errorf("clear fsync_slow: %w", err)
	}
	if !slowDrained {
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
	}

	// 用户缺页进程级快照清零（归因记录用；总量以 vfs_counters.user_faults 为准）。
	var pid uint32
	pfDrained, err := probes.DrainBatch(objs.PfProc, func(k uint32, pf vfsPfProc) error {
		w.PF[k] = namedCount{Comm: commString(pf.Comm), Value: pf.Count}
		w.PFKeys = append(w.PFKeys, k)
		return nil
	})
	if err != nil {
		return w, fmt.Errorf("clear pf_proc: %w", err)
	}
	if !pfDrained {
		var pf vfsPfProc
		iterPF := objs.PfProc.Iterate()
		for iterPF.Next(&pid, &pf) {
			w.PF[pid] = namedCount{Comm: commString(pf.Comm), Value: pf.Count}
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
	}

	// 孤儿 start 快照清扫（TTL 2×窗口）：扫描与删除都走批量，不可用回退逐键。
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
	sweepDone, err := probes.ScanBatch(objs.VfsStart, func(k uint32, v vfsVfsStart) error {
		if cutoff > 0 && v.Ts < cutoff {
			w.OrphanPIDs = append(w.OrphanPIDs, k)
		}
		return nil
	})
	if err != nil {
		return w, fmt.Errorf("sweep vfs_start: %w", err)
	}
	if !sweepDone {
		// 半途失败的扫描结果与回退全量重扫会重复，先清空。
		w.OrphanPIDs = w.OrphanPIDs[:0]
		sweep := objs.VfsStart.Iterate()
		for sweep.Next(&sid2, &st) {
			if cutoff > 0 && st.Ts < cutoff {
				w.OrphanPIDs = append(w.OrphanPIDs, sid2)
			}
		}
		if err := sweep.Err(); err != nil {
			return w, fmt.Errorf("iterate vfs_start: %w", err)
		}
	}
	delDone, err := probes.DeleteBatchKeys(objs.VfsStart, w.OrphanPIDs)
	if err != nil {
		return w, fmt.Errorf("clear orphan vfs_start: %w", err)
	}
	if !delDone {
		for _, k := range w.OrphanPIDs {
			if err := objs.VfsStart.Delete(k); err != nil && !isNotFound(err) {
				return w, fmt.Errorf("clear orphan vfs_start[%d]: %w", k, err)
			}
		}
	}
	w.OrphansCleaned = uint64(len(w.OrphanPIDs))

	// #47：/proc/vmstat pgmajfault 差值——memory.major_fault 唯一口径，
	// 与 tracepoint 可用性无关（两个模式都读）。
	p.mu.Lock()
	w.PFTraceActive = p.pfTrace
	p.mu.Unlock()
	w.MajFltDelta, w.MajFltDeltaOK = p.vmstatWindowDelta()
	return w, nil
}

// vmstatWindowDelta 读取 pgmajfault 并推进窗口基线。读取失败返回 ok=false
// 并逐窗显式上报 probe.status（绝不静默缺数据）；失败不推进基线，下一次
// 成功读取自动把失败期并入窗口差值（链不断）。Start 基线读取失败时首个
// 成功读取补立基线（delta=0，绝不拿开机累计值冒充本窗差值）。
func (p *Probe) vmstatWindowDelta() (delta uint64, ok bool) {
	cur, err := p.readVMStat()
	if err != nil {
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe": Name, "phase": "vmstat-read-error", "reason": err.Error(),
		})
		return 0, false
	}
	if !p.vmstatBaseOK {
		p.lastVMStat = cur
		p.vmstatBase = cur
		p.vmstatBaseOK = true
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe": Name, "phase": "vmstat-baseline-recovered", "value": cur,
			"note": "Start 基线读取失败，已由首个成功读取补立（本窗差值记 0，不拿累计值冒充）",
		})
		return 0, true
	}
	if cur >= p.lastVMStat {
		delta = cur - p.lastVMStat
	}
	p.lastVMStat = cur
	return delta, true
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

	stats := map[string]any{
		"probe":           Name,
		"window_start":    ws,
		"window_end":      we,
		"window_s":        windowS,
		"begins":          w.Counters.Begins,
		"exits_no_begin":  w.Counters.ExitsNoBegin,
		"kind_mismatch":   w.Counters.KindMismatch,
		"start_full":      w.Counters.StartFull,
		"orphans_cleaned": w.OrphansCleaned,
		"slow_fsync":      w.SlowFsyncSum,
		// #47：major_faults = pgmajfault 差值（唯一 major 口径）；
		// user_faults = tracepoint 计数（major+minor 混合，仅归因）。
		"major_faults": w.MajFltDelta,
		"user_faults":  w.UserFaults,
		"pf_mode":      pfModeLabel(w.PFTraceActive),
		"vmstat_ok":    w.MajFltDeltaOK,
		"degraded":     degraded,
	}
	// vmstat_base：Start 时的 pgmajfault 基线（窗口差值链的锚点）。对账脚本
	// 用它把分母对齐到探针存活期——V0→Start 段是传感器自身冷启动 major，
	// 探针尚不存在、窗口结构上不可能覆盖，必须从分母剔除而不是放宽判定。
	if p.vmstatBaseOK {
		stats["vmstat_base"] = p.vmstatBase
	}
	_ = p.em.EmitSensorRecord("vfs.stats", stats)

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

	// memory.major_fault：#47 唯一口径 = pgmajfault 窗口差值（系统级，
	// 与内核计数同源）。vmstat 读取失败时不发事件（宁缺毋错，缺数已由
	// probe.status vmstat-read-error 可见）；delta=0 的窗口沿袭不发事件。
	if w.MajFltDeltaOK && w.MajFltDelta > 0 {
		if err := p.em.EmitEventArtifactBatch(KindMajFlt, float64(w.MajFltDelta), bpfevent.EventOptions{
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
			"mode": "proc-vmstat",
			"note": "system-wide pgmajfault delta；任何内核上 tracepoint 都无法区分 major/minor，故无 per-pid major 归因",
		}); err != nil {
			return err
		}
	}

	// 用户缺页本地记录（#47）：tracepoint 计数 major+minor 混合，只做归因，
	// 绝不冒充 memory.major_fault（非契约 kind，本地记录通道）。
	if w.PFTraceActive && w.UserFaults > 0 {
		fields := map[string]any{
			"probe":        Name,
			"window_start": ws,
			"window_end":   we,
			"window_s":     windowS,
			"user_faults":  w.UserFaults,
			"note":         "exceptions:page_fault_user 计数全部用户缺页（major+minor 不可区分）；major 口径见 memory.major_fault（pgmajfault 差值）",
		}
		if top := topByValue(w.PF, topK); len(top) > 0 {
			fields["top"] = topJSON(top)
			mergeContainerLabels(fields, p.cri, top[0].PID)
		}
		if err := p.em.EmitSensorRecord("page_faults", fields); err != nil {
			return err
		}
	}
	return nil
}

// pfModeLabel 描述缺页观测模式（对账脚本与文档用）。
func pfModeLabel(trace bool) string {
	if trace {
		return "tracepoint+vmstat"
	}
	return "vmstat-only"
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

// ---- /proc/vmstat（memory.major_fault 唯一口径，#47） ----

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
