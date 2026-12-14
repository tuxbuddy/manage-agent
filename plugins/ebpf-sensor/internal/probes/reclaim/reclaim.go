// Package reclaim 实现直接内存回收与内核丢包位置探针（manage-agent#22）。
//
// 采集内容与降级路径：
//   - Direct Reclaim 延迟 log2 直方图（µs）：vmscan begin/end 按 pid（线程级）
//     配对，end 侧不读 tracepoint 专有字段（4.19→6.x 布局漂移免疫）；
//     begin 无 end 的孤儿由用户态 TTL 清扫（2×窗口）；
//     **两条入口都挂**（#63 实证）：节点级全局回收走
//     mm_vmscan_direct_reclaim_*，cgroup/pod 内存限额走
//     mm_vmscan_memcg_reclaim_*——6.8 + --memory 容器实测前者计数 0、
//     后者 107，只挂前者则真实 K8s 上「pod 限额 → 直接回收」入口为空。
//     两者 entry 布局一致、共用配对逻辑；窗口级 scope 标签
//     （direct/memcg/mixed）+ memcg_begins 给出路径拆分，绝不冒充；
//     memcg tracepoint 缺失的内核降级说明，direct 路径不受影响；
//   - 进程级回收 Top-K（LRU 4096）；
//   - net.skb_drop 计数：内核 ≥5.17 读 reason 枚举（数值→名称由用户态从
//     tracefs format 的 __print_symbolic 表提取，内核自述零伪造；表不可用时
//     如实输出十进制码）；<5.17 的 kfree_skb 事件没有 reason 字段（挂载期
//     越界读 ctx->reason 会被内核以 EACCES 拒绝，见 skbAttachChain），改挂
//     legacy 形态并一律忽略 reason，降级为丢弃调用点地址经 kallsyms 符号化
//     （解析失败输出十六进制原始地址并标注 unresolved，绝不伪造符号名）；
//   - 设备维度（(reason, ifindex) 交叉聚合）依赖 BTF CO-RE 读 skb->dev；
//     BTF 缺失自动改挂无设备版本程序，退化为 reason/call-site 维度。
//
// 高频限速：全部聚合在内核 per-CPU map 完成，用户态每窗口读取清零；
// reason 128 / device 256 / call-site 256 条目有界，超限计数可观测。
//
// 事件输出：
//   - memory.direct_reclaim 直方图批次（value=p99 桶上界近似，µs）；
//   - net.skb_drop 事件（value=窗口内该 reason 计数，labels reason/device，
//     call-site 明细经 artifact_ref 关联）；
//   - reclaim.stats / skb.stats 本地记录（配对/清扫/丢弃计数）。
package reclaim

//go:generate bash ../../../bpf-generate.sh reclaim bpf/reclaim_kern.c

import (
	"context"
	"encoding/json"
	"fmt"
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
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/ksym"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
)

// Name 是探针标识（与 features.DefaultRequirements 一致）。
const Name = "reclaim_skbdrop"

// 契约 kind：direct reclaim 直方图（µs）与内核丢包计数。
const (
	KindReclaim = "memory.direct_reclaim"
	KindSkbDrop = "net.skb_drop"
)

// LegacyReasonLabel 是老内核（<5.17，无 reason 字段）的固定标注：
// 语义为「本内核不提供丢弃原因枚举」，配合 call_site 标签使用。
const LegacyReasonLabel = "unsupported"

const (
	defaultInterval = 15 * time.Second
	topK            = 8
	// orphanFactor：begin 快照超过 2×窗口未被 end 消费视为孤儿（清扫兜底）。
	orphanFactor = 2
)

// Probe 是直接内存回收 + kfree_skb 探针。
type Probe struct {
	em       probes.Emitter
	interval time.Duration
	agentID  string

	// kernelDropReason：内核 ≥5.17（reason 字段真实存在）；
	// reasons 为空表示名称表不可得：如实输出十进制 reason 码。
	kernelDropReason bool
	devBTF           bool
	reasons          map[uint32]string
	ksyms            *ksym.Table
	ifnames          *ifindexResolver
	cri              *cri.Resolver // 容器元数据富化（可选，nil = 未启用）

	mu       sync.Mutex
	links    []link.Link
	objs     *reclaimObjects
	degraded []string
	closed   bool
}

// New 构造探针。
func New(em probes.Emitter, interval time.Duration, agentID string) *Probe {
	if interval <= 0 {
		interval = defaultInterval
	}
	return &Probe{em: em, interval: interval, agentID: agentID, ksyms: ksym.Shared(), ifnames: newIfindexResolver("")}
}

// Name 实现 probes.Probe。
func (p *Probe) Name() string { return Name }

// SetContainerEnricher 注入 CRI 容器元数据富化器（#15；在 Start 前调用）。
// nil 或未解析时事件不带容器标签。
func (p *Probe) SetContainerEnricher(r *cri.Resolver) { p.cri = r }

// SpecForBudget 实现 probes.BudgetSpecProvider（#14 map 内存预算核算，
// 使用未加载的 CollectionSpec 逐 map 估算）。
func (p *Probe) SpecForBudget() (*ebpf.CollectionSpec, error) { return loadReclaim() }

// Check 实现 probes.Probe：经典 tracepoint + map 聚合，无 BTF / 事件通道硬依赖。
func (p *Probe) Check(rep features.Report) probes.Decision {
	p.mu.Lock()
	defer p.mu.Unlock()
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
	p.devBTF = rep.Supports(features.CheckBTF)
	p.dropReasonMode(rep)
	return probes.Decision{Enabled: true}
}

// dropReasonMode 依据内核版本与 tracefs format 自述表决定 kfree_skb 归因模式。
func (p *Probe) dropReasonMode(rep features.Report) {
	p.kernelDropReason = false
	p.reasons = nil
	major, minor, ok := parseKernelVersion(rep.KernelRelease)
	if !ok || major < 5 || (major == 5 && minor < 17) {
		p.degraded = append(p.degraded,
			"skb_drop_reason enum unavailable (kernel "+rep.KernelRelease+" < 5.17): call-site symbol attribution")
		return
	}
	p.kernelDropReason = true
	names := parseDropReasonFormat(readTracefsFile("events/skb/kfree_skb/format"))
	table := buildReasonTable(names, major, minor)
	if table == nil {
		// reason 数值仍有效（内核 ≥5.17），仅名称表不可得：如实输出十进制码。
		p.degraded = append(p.degraded,
			"skb_drop_reason name table unavailable (tracefs format unreadable or unanchored): numeric reason codes")
		return
	}
	p.reasons = table
}

// Start 实现 probes.Probe。
func (p *Probe) Start(ctx context.Context) error {
	objs := &reclaimObjects{}
	if err := loadReclaimObjects(objs, nil); err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}
	p.mu.Lock()
	kernelReason, devBTF := p.kernelDropReason, p.devBTF
	p.mu.Unlock()

	// 必备 tracepoint：vmscan begin/end（两程序都不读 ctx 专有字段，
	// 4.19→6.x 布局漂移免疫）。
	for _, tp := range []struct {
		group, name string
		prog        *ebpf.Program
	}{
		{"vmscan", "mm_vmscan_direct_reclaim_begin", objs.TpReclaimBegin},
		{"vmscan", "mm_vmscan_direct_reclaim_end", objs.TpReclaimEnd},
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

	// memcg 限额路径（#63 实证）：6.8 + --memory 容器实测
	// mm_vmscan_direct_reclaim_begin 计数 0、mm_vmscan_memcg_reclaim_begin
	// 计数 107——只挂 direct 入口，真实 K8s 上「pod 内存限额 → 直接回收」
	// 的富化入口就是空的。可选挂载：内核没有该 tracepoint 时降级说明，
	// direct 路径照常工作（两条 entry 布局一致，共用同一套配对逻辑）。
	memcgTPs := []struct {
		group, name string
		prog        *ebpf.Program
	}{
		{"vmscan", "mm_vmscan_memcg_reclaim_begin", objs.TpReclaimBeginMemcg},
		{"vmscan", "mm_vmscan_memcg_reclaim_end", objs.TpReclaimEndMemcg},
	}
	var memcgLinks []link.Link
	var memcgErr error
	for _, tp := range memcgTPs {
		l, err := link.Tracepoint(tp.group, tp.name, tp.prog, nil)
		if err != nil {
			memcgErr = fmt.Errorf("%s:%s: %w", tp.group, tp.name, err)
			break
		}
		memcgLinks = append(memcgLinks, l)
	}
	if memcgErr != nil {
		for _, l := range memcgLinks {
			_ = l.Close()
		}
		p.appendDegraded(fmt.Sprintf(
			"attach vmscan memcg reclaim tracepoint unavailable (%v): pod memory-limit reclaim path not covered (direct path unaffected)",
			memcgErr))
	} else {
		p.mu.Lock()
		p.links = append(p.links, memcgLinks...)
		p.mu.Unlock()
	}

	// kfree_skb：挂载链选形态（语义见 skbAttachChain）——同一 tracepoint 只挂
	// 链上第一个成功的程序（挂两个会让每次丢包被 record_drop_common 计两遍）；
	// 首选失败回退并如实降级，全部失败才整体失败。
	chain := skbAttachChain(objs, kernelReason, devBTF)
	attached := -1
	var firstErr error
	for i, cand := range chain {
		l, err := link.Tracepoint("skb", "kfree_skb", cand.prog, nil)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if i == len(chain)-1 {
				_ = objs.Close()
				return fmt.Errorf("attach skb:kfree_skb (%s): %w", cand.form, err)
			}
			continue
		}
		p.mu.Lock()
		p.links = append(p.links, l)
		p.mu.Unlock()
		attached = i
		break
	}
	if attached > 0 {
		p.recordDegraded(fmt.Sprintf("attach skb:kfree_skb %s unavailable (%v): falling back to %s",
			chain[0].form, firstErr, chain[attached].form))
	}

	// 挂载全部成功后才登记 objs：tick/Close 都按 p.objs 取用。
	// 漏掉这一步会让 p.objs 恒为 nil —— 每个采集窗口都报 "probe not started"，
	// 探针看着 started 却永远发不出 reclaim 统计（oom/blockio/vfs 等同类探针
	// 都在 Start 里登记）。
	p.mu.Lock()
	p.objs = objs
	p.mu.Unlock()

	go p.run(ctx)
	return nil
}

// skbAttachCandidate 是 kfree_skb 挂载链上的一个候选（形态名 + 程序）。
type skbAttachCandidate struct {
	form string
	prog *ebpf.Program
}

// skbAttachChain 按内核能力给出 skb:kfree_skb 的挂载候选链（首选 → 回退）。
// 同一 tracepoint 只挂链上第一个成功的程序（挂两个会让每次丢包被
// record_drop_common 计两遍）：
//
//	kernel ≥5.17 + BTF → tp_kfree_skb_dev（reason+设备）→ tp_kfree_skb（reason）
//	kernel ≥5.17       → tp_kfree_skb（reason）
//	kernel <5.17 + BTF → tp_kfree_skb_dev_legacy（call-site+设备）→ tp_kfree_skb_legacy
//	kernel <5.17       → tp_kfree_skb_legacy（call-site）
//
// <5.17 必须用 legacy 形态：老内核的 kfree_skb 事件没有 reason 字段
// （trace_event_get_offsets==26），挂载期内核校验
// prog->aux->max_ctx_offset ≤ trace_event_get_offsets，读 ctx->reason 的
// 程序被 PERF_EVENT_IOC_SET_BPF 以 EACCES 拒绝——即 Debian 5.10 QEMU 矩阵
// 上的 "setting perf event bpf program: permission denied"（加载期不查，
// 所以错误出现在挂载而非加载）。纯函数，供单测。
func skbAttachChain(objs *reclaimObjects, kernelReason, devBTF bool) []skbAttachCandidate {
	baseForm, devForm := "tp_kfree_skb", "tp_kfree_skb_dev"
	baseProg, devProg := objs.TpKfreeSkb, objs.TpKfreeSkbDev
	if !kernelReason {
		baseForm, devForm = "tp_kfree_skb_legacy", "tp_kfree_skb_dev_legacy"
		baseProg, devProg = objs.TpKfreeSkbLegacy, objs.TpKfreeSkbDevLegacy
	}
	if devBTF {
		return []skbAttachCandidate{{devForm, devProg}, {baseForm, baseProg}}
	}
	return []skbAttachCandidate{{baseForm, baseProg}}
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
		return fmt.Errorf("close reclaim probe: %s", strings.Join(errs, "; "))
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
// reclaim.stats 的 degraded 字段如实上报。
func (p *Probe) appendDegraded(reason string) {
	p.mu.Lock()
	p.degraded = append(p.degraded, reason)
	p.mu.Unlock()
}

// reclaimScopeLabel 汇总本窗口的回收入口路径（#63）：
//
//	direct —— 只有 mm_vmscan_direct_reclaim_*（节点级全局回收）
//	memcg  —— 只有 mm_vmscan_memcg_reclaim_*（cgroup/pod 内存限额）
//	mixed  —— 两条入口都有
//	none   —— 本窗口没有 begin（histogram 也不会发射）
//
// 两条入口的直方图是同一总体，路径拆分只能到窗口级；如实标注，
// 绝不把 memcg 路径冒充成 direct（6.8+ 实测 direct 对 pod 限额不发射）。
// memcg_begins 是 begins 的子集，故 memcg ≥ begins 时整体判为 memcg。
func reclaimScopeLabel(begins, memcgBegins uint64) string {
	switch {
	case begins == 0 && memcgBegins == 0:
		return "none"
	case memcgBegins == 0:
		return "direct"
	case memcgBegins >= begins:
		return "memcg"
	default:
		return "mixed"
	}
}

func (p *Probe) run(ctx context.Context) {
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if err := p.tick(now); err != nil {
				_ = p.em.EmitSensorRecord("probe.status", map[string]any{
					"probe": Name, "phase": "collect-error", "reason": err.Error(),
				})
			}
		}
	}
}

// tick 完成一个采集窗口：读内核聚合、清零、发射事件。
func (p *Probe) tick(now time.Time) error {
	p.mu.Lock()
	objs := p.objs
	p.mu.Unlock()
	if objs == nil {
		return fmt.Errorf("probe not started")
	}
	w := newWindow()
	w.WindowStart = now.Add(-p.interval)
	w.WindowEnd = now

	if err := p.collectReclaim(objs, &w); err != nil {
		return err
	}
	if err := p.collectSkb(objs, &w); err != nil {
		return err
	}
	return p.emit(&w)
}

// ---- direct reclaim 聚合 ----

func (p *Probe) collectReclaim(objs *reclaimObjects, w *window) error {
	var perCPUHist []reclaimReclaimHist
	if err := objs.ReclaimHist.Lookup(uint32(0), &perCPUHist); err != nil {
		return fmt.Errorf("lookup reclaim_hist: %w", err)
	}
	w.ReclaimHist = make([]uint64, histolog.MaxSlots)
	for _, h := range perCPUHist {
		for i := 0; i < histolog.MaxSlots && i < len(h.Slots); i++ {
			w.ReclaimHist[i] += h.Slots[i]
		}
	}
	zero := make([]reclaimReclaimHist, len(perCPUHist))
	if err := objs.ReclaimHist.Put(uint32(0), zero); err != nil {
		return fmt.Errorf("reset reclaim_hist: %w", err)
	}

	var perCPUCnt []reclaimReclaimCounters
	if err := objs.ReclaimCounters.Lookup(uint32(0), &perCPUCnt); err != nil {
		return fmt.Errorf("lookup reclaim_counters: %w", err)
	}
	for _, c := range perCPUCnt {
		w.Begins += c.Begins
		w.Ends += c.Ends
		w.EndsNoBegin += c.EndsNoBegin
		w.StartFull += c.StartFull
		w.MemcgBegins += c.MemcgBegins
	}
	zeroC := make([]reclaimReclaimCounters, len(perCPUCnt))
	if err := objs.ReclaimCounters.Put(uint32(0), zeroC); err != nil {
		return fmt.Errorf("reset reclaim_counters: %w", err)
	}

	// 进程级聚合快照并清空：优先批量查删（#52 第二轮），不可用回退逐键。
	// Slots 按值复制：批量回调的 value 来自复用缓冲，取切片会跨条目串值。
	var tgid uint32
	procDrained, err := probes.DrainBatch(objs.ReclaimProc, func(k uint32, ps reclaimReclaimProc) error {
		slots := ps.Slots
		w.ReclaimProcs[k] = procReclaim{
			Comm:    commString(ps.Comm),
			TotalUS: ps.TotalUs,
			Count:   ps.Count,
			Slots:   slots[:],
		}
		w.ReclaimProcKeys = append(w.ReclaimProcKeys, k)
		return nil
	})
	if err != nil {
		return fmt.Errorf("clear reclaim_proc: %w", err)
	}
	if !procDrained {
		var ps reclaimReclaimProc
		iter := objs.ReclaimProc.Iterate()
		for iter.Next(&tgid, &ps) {
			w.ReclaimProcs[tgid] = procReclaim{
				Comm:    commString(ps.Comm),
				TotalUS: ps.TotalUs,
				Count:   ps.Count,
				Slots:   ps.Slots[:],
			}
			w.ReclaimProcKeys = append(w.ReclaimProcKeys, tgid)
		}
		if err := iter.Err(); err != nil {
			return fmt.Errorf("iterate reclaim_proc: %w", err)
		}
		for _, k := range w.ReclaimProcKeys {
			if err := objs.ReclaimProc.Delete(k); err != nil && !isNotFound(err) {
				return fmt.Errorf("clear reclaim_proc[%d]: %w", k, err)
			}
		}
	}
	w.ReclaimTop = topReclaim(w.ReclaimProcs, topK)

	// 孤儿 begin 快照清扫（TTL 2×窗口）：扫描与删除都走批量，不可用回退逐键。
	mono, err := kernelMonotonicNS()
	if err != nil {
		return fmt.Errorf("read CLOCK_MONOTONIC: %w", err)
	}
	var cutoff uint64
	if mono > uint64(orphanFactor)*uint64(p.interval.Nanoseconds()) {
		cutoff = mono - uint64(orphanFactor)*uint64(p.interval.Nanoseconds())
	}
	var pid uint32
	var rs reclaimReclaimStart
	sweepDone, err := probes.ScanBatch(objs.ReclaimStart, func(k uint32, v reclaimReclaimStart) error {
		if cutoff > 0 && v.Ts < cutoff {
			w.OrphanPIDs = append(w.OrphanPIDs, k)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("sweep reclaim_start: %w", err)
	}
	if !sweepDone {
		// 半途失败的扫描结果与回退全量重扫会重复，先清空。
		w.OrphanPIDs = w.OrphanPIDs[:0]
		sweep := objs.ReclaimStart.Iterate()
		for sweep.Next(&pid, &rs) {
			if cutoff > 0 && rs.Ts < cutoff {
				w.OrphanPIDs = append(w.OrphanPIDs, pid)
			}
		}
		if err := sweep.Err(); err != nil {
			return fmt.Errorf("iterate reclaim_start: %w", err)
		}
	}
	delDone, err := probes.DeleteBatchKeys(objs.ReclaimStart, w.OrphanPIDs)
	if err != nil {
		return fmt.Errorf("clear orphan reclaim_start: %w", err)
	}
	if !delDone {
		for _, k := range w.OrphanPIDs {
			if err := objs.ReclaimStart.Delete(k); err != nil && !isNotFound(err) {
				return fmt.Errorf("clear orphan reclaim_start[%d]: %w", k, err)
			}
		}
	}
	w.OrphansCleaned = uint64(len(w.OrphanPIDs))
	return nil
}

// ---- kfree_skb 聚合 ----

func (p *Probe) collectSkb(objs *reclaimObjects, w *window) error {
	var perCPUSkb []reclaimSkbCounters
	if err := objs.SkbCounters.Lookup(uint32(0), &perCPUSkb); err != nil {
		return fmt.Errorf("lookup skb_counters: %w", err)
	}
	for _, c := range perCPUSkb {
		w.Drops += c.Drops
		w.ReasonFull += c.ReasonFull
		w.DevFull += c.DevFull
	}
	zero := make([]reclaimSkbCounters, len(perCPUSkb))
	if err := objs.SkbCounters.Put(uint32(0), zero); err != nil {
		return fmt.Errorf("reset skb_counters: %w", err)
	}

	// reason → 次数（percpu hash 快照清零）。
	var code uint32
	var perCPUCode []uint64
	iter := objs.DropReason.Iterate()
	for iter.Next(&code, &perCPUCode) {
		var sum uint64
		for _, v := range perCPUCode {
			sum += v
		}
		w.ReasonCounts[code] += sum
		w.ReasonKeys = append(w.ReasonKeys, code)
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("iterate drop_reason: %w", err)
	}
	for _, k := range w.ReasonKeys {
		if err := objs.DropReason.Delete(k); err != nil && !isNotFound(err) {
			return fmt.Errorf("clear drop_reason[%d]: %w", k, err)
		}
	}

	// (reason, ifindex) → 次数。
	var dk reclaimDropDevKey
	var perCPUDev []uint64
	iterDev := objs.DropDev.Iterate()
	for iterDev.Next(&dk, &perCPUDev) {
		var sum uint64
		for _, v := range perCPUDev {
			sum += v
		}
		w.DevCounts[reasonDev{reason: dk.Reason, ifindex: dk.Ifindex}] += sum
		w.DevKeys = append(w.DevKeys, reasonDev{reason: dk.Reason, ifindex: dk.Ifindex})
	}
	if err := iterDev.Err(); err != nil {
		return fmt.Errorf("iterate drop_dev: %w", err)
	}
	for _, k := range w.DevKeys {
		if err := objs.DropDev.Delete(reclaimDropDevKey{Reason: k.reason, Ifindex: k.ifindex}); err != nil && !isNotFound(err) {
			return fmt.Errorf("clear drop_dev: %w", err)
		}
	}

	// ifindex → 次数。
	var idx uint32
	var perCPUIdx []uint64
	iterIdx := objs.DropIfindex.Iterate()
	for iterIdx.Next(&idx, &perCPUIdx) {
		var sum uint64
		for _, v := range perCPUIdx {
			sum += v
		}
		w.IfindexCounts[idx] += sum
		w.IfindexKeys = append(w.IfindexKeys, idx)
	}
	if err := iterIdx.Err(); err != nil {
		return fmt.Errorf("iterate drop_ifindex: %w", err)
	}
	for _, k := range w.IfindexKeys {
		if err := objs.DropIfindex.Delete(k); err != nil && !isNotFound(err) {
			return fmt.Errorf("clear drop_ifindex[%d]: %w", k, err)
		}
	}

	// 调用点地址 → 次数（LRU，非 percpu）。
	var addr uint64
	var cnt uint64
	iterSite := objs.DropSite.Iterate()
	for iterSite.Next(&addr, &cnt) {
		w.SiteCounts[addr] += cnt
		w.SiteKeys = append(w.SiteKeys, addr)
	}
	if err := iterSite.Err(); err != nil {
		return fmt.Errorf("iterate drop_site: %w", err)
	}
	for _, k := range w.SiteKeys {
		if err := objs.DropSite.Delete(k); err != nil && !isNotFound(err) {
			return fmt.Errorf("clear drop_site[0x%x]: %w", k, err)
		}
	}

	// 调用点符号解析（一次解析，事件与产物共用）。只为实际发射的 Top-K
	// 调用点解析（#52 第四轮：与 offcpu Top-K 折叠同理——解析只服务于产物，
	// 全量解析是浪费；SiteSyms 的两个消费方 siteJSON/emit 都只取 topSites）。
	for _, addr := range topSites(w.SiteKeys, w.SiteCounts, topK) {
		text, unresolved := p.ksyms.ResolveOrHex(addr)
		w.SiteSyms[addr] = siteSym{text: text, unresolved: unresolved}
	}
	return nil
}

// ---- 发射 ----

func (p *Probe) emit(w *window) error {
	windowS := w.WindowEnd.Sub(w.WindowStart).Seconds()
	if windowS <= 0 {
		windowS = p.interval.Seconds()
	}
	ws := w.WindowStart.UTC().Format(timeRFC3339)
	we := w.WindowEnd.UTC().Format(timeRFC3339)

	p.mu.Lock()
	degraded := append([]string(nil), p.degraded...)
	reasonMode := p.kernelDropReason && p.reasons != nil
	legacy := !p.kernelDropReason
	reasonNames := p.reasons
	p.mu.Unlock()

	// direct reclaim：本地统计 + 直方图批次。
	if err := p.em.EmitSensorRecord("reclaim.stats", map[string]any{
		"probe":           Name,
		"window_start":    ws,
		"window_end":      we,
		"window_s":        windowS,
		"begins":          w.Begins,
		"memcg_begins":    w.MemcgBegins,
		"scope":           reclaimScopeLabel(w.Begins, w.MemcgBegins),
		"ends":            w.Ends,
		"ends_no_begin":   w.EndsNoBegin,
		"start_full":      w.StartFull,
		"orphans_cleaned": w.OrphansCleaned,
		"degraded":        degraded,
	}); err != nil {
		return err
	}
	if histolog.Total(w.ReclaimHist) > 0 {
		histJSON, err := json.Marshal(histolog.HistogramMap(w.ReclaimHist))
		if err != nil {
			return err
		}
		labels := map[string]any{
			"quality":         features.QualityValid,
			"agent_id":        p.agentID,
			"window_start":    ws,
			"window_end":      we,
			"window_s":        windowS,
			"begins":          w.Begins,
			"memcg_begins":    w.MemcgBegins,
			// #63：本窗口回收走的是哪条入口（direct / memcg / mixed）——
			// 两条入口的直方图是同一总体，路径拆分靠这个标签 + memcg_begins。
			"scope":           reclaimScopeLabel(w.Begins, w.MemcgBegins),
			"ends":            w.Ends,
			"orphans_cleaned": w.OrphansCleaned,
			"degraded":        len(degraded) > 0,
		}
		if len(w.ReclaimTop) > 0 {
			labels["top_pid"] = w.ReclaimTop[0].PID
			labels["top_comm"] = w.ReclaimTop[0].Comm
			labels["top_reclaim_us"] = w.ReclaimTop[0].TotalUS
			mergeContainerLabels(labels, p.cri, w.ReclaimTop[0].PID)
		}
		extra := map[string]any{"top": reclaimTopJSON(w.ReclaimTop)}
		if err := p.em.EmitHistogramBatch(KindReclaim, histJSON, bpfevent.EventOptions{Labels: labels}, extra); err != nil {
			return err
		}
	}

	// skb drop：本地统计 + 按 reason（或 call-site）的契约事件。
	skbArtifact := map[string]any{
		"sites":          siteJSON(w.SiteKeys, w.SiteCounts, w.SiteSyms, topK),
		"legacy_mode":    legacy,
		"numeric_reason": reasonMode == false && !legacy,
	}
	if err := p.em.EmitSensorRecord("skb.stats", map[string]any{
		"probe":          Name,
		"window_start":   ws,
		"window_end":     we,
		"window_s":       windowS,
		"drops":          w.Drops,
		"reason_full":    w.ReasonFull,
		"dev_full":       w.DevFull,
		"reason_mode":    skbMode(reasonMode, legacy),
		"sites":          len(w.SiteCounts),
		"degraded":       degraded,
	}); err != nil {
		return err
	}
	if w.Drops == 0 {
		return nil
	}

	// 事件标签中的设备名：优先 (reason, ifindex) 交叉聚合的该 reason 主设备。
	devName := func(idx uint32) (string, bool) {
		name, ok := p.ifnames.resolve(idx)
		return name, ok
	}

	if legacy {
		// 老内核：按调用点聚合；reason 一律 "unsupported"，不伪造名称。
		for _, s := range topSites(w.SiteKeys, w.SiteCounts, topK) {
			sym := w.SiteSyms[s]
			_, dev, devOK := dominantDevice(w) // call-site 维度无 reason 配对，设备取全窗口主设备
			labels := map[string]any{
				"quality":      features.QualityValid,
				"agent_id":     p.agentID,
				"reason":       LegacyReasonLabel,
				"call_site":    sym.text,
				"unresolved":   sym.unresolved,
				"window_start": ws,
				"window_end":   we,
				"window_s":     windowS,
			}
			if devOK {
				labels["device"] = dev
			}
			if err := p.em.EmitEventArtifactBatch(KindSkbDrop, float64(w.SiteCounts[s]),
				bpfevent.EventOptions{Labels: labels}, "skb_drops", skbArtifact); err != nil {
				return err
			}
		}
		return nil
	}

	for _, code := range topReasons(w.ReasonKeys, w.ReasonCounts, topK) {
		reasonLabel := reasonLabel(code, reasonNames)
		labels := map[string]any{
			"quality":      features.QualityValid,
			"agent_id":     p.agentID,
			"reason":       reasonLabel,
			"reason_code":  code,
			"window_start": ws,
			"window_end":   we,
			"window_s":     windowS,
		}
		if dev, idx, ok := dominantDeviceForReason(code, w, devName); ok {
			labels["device"] = dev
			labels["device_ifindex"] = idx
		}
		if err := p.em.EmitEventArtifactBatch(KindSkbDrop, float64(w.ReasonCounts[code]),
			bpfevent.EventOptions{Labels: labels}, "skb_drops", skbArtifact); err != nil {
			return err
		}
	}
	return nil
}

// ---- 数据形态（纯结构，供单测） ----

type procReclaim struct {
	Comm    string
	TotalUS uint64
	Count   uint64
	Slots   []uint64
}

type reclaimTopEntry struct {
	PID     uint32
	Comm    string
	TotalUS uint64
	Count   uint64
}

type reasonDev struct {
	reason  uint32
	ifindex uint32
}

type siteSym struct {
	text       string
	unresolved bool
}

type window struct {
	WindowStart, WindowEnd time.Time

	ReclaimHist  []uint64
	Begins       uint64
	Ends         uint64
	EndsNoBegin  uint64
	StartFull    uint64
	// MemcgBegins 是 memcg 限额路径的 begin 数（#63）：与 Begins 一起给出
	// 本窗口的回收路径拆分（direct / memcg / mixed），见 reclaimScopeLabel。
	MemcgBegins    uint64
	OrphanPIDs     []uint32
	OrphansCleaned uint64

	ReclaimProcs    map[uint32]procReclaim
	ReclaimProcKeys []uint32
	ReclaimTop      []reclaimTopEntry

	Drops        uint64
	ReasonFull   uint64
	DevFull      uint64
	ReasonCounts map[uint32]uint64
	ReasonKeys   []uint32
	DevCounts    map[reasonDev]uint64
	DevKeys      []reasonDev
	IfindexCounts map[uint32]uint64
	IfindexKeys  []uint32
	SiteCounts   map[uint64]uint64
	SiteKeys     []uint64
	SiteSyms     map[uint64]siteSym
}

func newWindow() window {
	return window{
		ReclaimProcs:  map[uint32]procReclaim{},
		ReasonCounts:  map[uint32]uint64{},
		DevCounts:     map[reasonDev]uint64{},
		IfindexCounts: map[uint32]uint64{},
		SiteCounts:    map[uint64]uint64{},
		SiteSyms:      map[uint64]siteSym{},
	}
}

func topReclaim(m map[uint32]procReclaim, k int) []reclaimTopEntry {
	if k <= 0 {
		return nil
	}
	all := make([]reclaimTopEntry, 0, len(m))
	for pid, ps := range m {
		all = append(all, reclaimTopEntry{PID: pid, Comm: ps.Comm, TotalUS: ps.TotalUS, Count: ps.Count})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].TotalUS != all[j].TotalUS {
			return all[i].TotalUS > all[j].TotalUS
		}
		return all[i].PID < all[j].PID
	})
	if len(all) > k {
		all = all[:k]
	}
	return all
}

func topReasons(keys []uint32, counts map[uint32]uint64, k int) []uint32 {
	out := append([]uint32(nil), keys...)
	sort.Slice(out, func(i, j int) bool {
		if counts[out[i]] != counts[out[j]] {
			return counts[out[i]] > counts[out[j]]
		}
		return out[i] < out[j]
	})
	if len(out) > k {
		out = out[:k]
	}
	return out
}

func topSites(keys []uint64, counts map[uint64]uint64, k int) []uint64 {
	out := append([]uint64(nil), keys...)
	sort.Slice(out, func(i, j int) bool {
		if counts[out[i]] != counts[out[j]] {
			return counts[out[i]] > counts[out[j]]
		}
		return out[i] < out[j]
	})
	if len(out) > k {
		out = out[:k]
	}
	return out
}

// dominantDeviceForReason 返回该 reason 交叉聚合下计数最大的设备名与 ifindex。
func dominantDeviceForReason(code uint32, w *window, name func(uint32) (string, bool)) (string, uint32, bool) {
	bestIdx, bestCnt := uint32(0), uint64(0)
	for _, k := range w.DevKeys {
		if k.reason != code {
			continue
		}
		if c := w.DevCounts[k]; c > bestCnt {
			bestCnt, bestIdx = c, k.ifindex
		}
	}
	if bestCnt == 0 {
		// 无交叉聚合（未挂设备程序）：退化为全局主设备。
		for _, idx := range w.IfindexKeys {
			if c := w.IfindexCounts[idx]; c > bestCnt {
				bestCnt, bestIdx = c, idx
			}
		}
	}
	if bestCnt == 0 {
		return "", 0, false
	}
	if n, ok := name(bestIdx); ok {
		return n, bestIdx, true
	}
	return "", 0, false
}

// dominantDevice 返回全窗口计数最大的设备（call-site 模式无 reason 维度）。
func dominantDevice(w *window) (uint32, string, bool) {
	bestIdx, bestCnt := uint32(0), uint64(0)
	for _, idx := range w.IfindexKeys {
		if c := w.IfindexCounts[idx]; c > bestCnt {
			bestCnt, bestIdx = c, idx
		}
	}
	if bestCnt == 0 {
		return 0, "", false
	}
	return bestIdx, strconv.FormatUint(uint64(bestIdx), 10), true
}

// reasonLabel：有名称表用名称；否则如实输出十进制码（绝不造名）。
func reasonLabel(code uint32, table map[uint32]string) string {
	if n, ok := table[code]; ok && n != "" {
		return n
	}
	return strconv.FormatUint(uint64(code), 10)
}

func siteJSON(keys []uint64, counts map[uint64]uint64, syms map[uint64]siteSym, k int) []map[string]any {
	out := make([]map[string]any, 0, k)
	for _, addr := range topSites(keys, counts, k) {
		sym := syms[addr]
		out = append(out, map[string]any{
			"addr":       fmt.Sprintf("0x%x", addr),
			"call_site":  sym.text,
			"unresolved": sym.unresolved,
			"count":      counts[addr],
		})
	}
	return out
}

func reclaimTopJSON(top []reclaimTopEntry) []map[string]any {
	out := make([]map[string]any, 0, len(top))
	for _, t := range top {
		out = append(out, map[string]any{
			"pid": t.PID, "comm": t.Comm, "total_us": t.TotalUS, "count": t.Count,
		})
	}
	return out
}

func skbMode(reasonMode, legacy bool) string {
	switch {
	case legacy:
		return "call-site"
	case reasonMode:
		return "reason"
	default:
		return "reason-numeric"
	}
}

// ---- 小工具 ----

const timeRFC3339 = "2006-01-02T15:04:05Z"

// mergeContainerLabels 把 CRI 解析出的容器标签合入 labels（#15 只读富化；
// 未解析/未启用时为 no-op，绝不猜测）。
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

// kernelMonotonicNS 读取内核 CLOCK_MONOTONIC（与 bpf_ktime_get_ns 同源）。
func kernelMonotonicNS() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec), nil
}
