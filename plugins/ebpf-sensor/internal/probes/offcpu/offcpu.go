// Package offcpu 实现 Off-CPU 时间观测探针（manage-agent#16 Off-CPU 部分）。
//
// sched:sched_switch 配对：prev_state != 0（真切出——睡眠/锁等待/IO 等待/
// 内存回收等待）记切出时刻，切回时计算时长；被抢占不计（排队延迟归 #10
// runqlat）。仅超阈值（默认 10ms 可配）样本计入全局 ns 直方图与进程级
// Top-K（LRU 4096）；孤儿切出快照由 2×窗口用户态清扫兜底。
//
// 内核阻塞栈（#16 验收项）：切出时（此刻 current==prev）bpf_get_stackid 抓
// prev 任务内核栈（非 USER_STACK），连同 prev_state 等待类写入切出快照；
// 切入时超阈值样本按 (pid, stackid, wait_class) 聚合（HASH 1024），用户态经
// internal/ksym 符号化为根在前 folded 文本，随 offcpu.stacks 制品发射
// （artifact_ref / 制品字节数 / 丢失计数与 profile 制品同口径）。
//
// 等待类分级（诚实边界）：按 prev_state 位分为 interruptible /
// uninterruptible / killable / frozen / stopped / other。prev_state 层级无法
// 区分「锁等待 vs 磁盘 IO」（同为不可中断），也不识别具体锁；direct-reclaim
// 归因依赖 reclaim 探针同窗口记录对照（reclaim_note 字段如实标注），本探针
// 绝不臆造等待原因。
//
// 降级：内核栈图/bpf_get_stackid 不可用（CONFIG_STACKTRACE 缺失、
// sysctl_perf_event_max_stack 过小、verifier 拒绝等）→ 自动改载无栈变体
// （SENSOR_NO_STACKS 构建），直方图/Top-K 照常工作；降级原因在**首个聚合
// 窗口**发 probe.status phase=degraded（必须晚于 runner 的 started——矩阵
// harness 按首个相位判终态，见 flushPendingDegraded），两步加载都失败则
// Start 返回结构化 failed（双重原因）。Start 内绝不发状态记录、绝不静默；
// 本探针无 BTF / 事件通道依赖。
//
// 降级语义（#65）：无栈内核上每个 offcpu.stats 窗口记录带
// stack_quality=unsupported + stack_reason（原始加载失败原因），有栈时为
// stack_quality=valid；栈缺失期间**不发射** offcpu.stacks（无栈可报就不报，
// 绝不伪造栈内容），消费方据 stack_quality 即可区分「本窗口无阻塞栈数据」
// 与「有阻塞栈但本窗口无超阈值样本」。
//
// 输出边界（诚实）：bpf-event/v1 尚无 offcpu kind（kind 扩展须走 #19 流程
// 与 system-monitor 对齐），本探针仅输出 offcpu.stats / offcpu.top /
// offcpu.stacks 本地记录，不伪造契约事件。
package offcpu

//go:generate bash ../../../bpf-generate.sh offcpu bpf/offcpu_kern.c
// 无栈降级变体：内核栈图/bpf_get_stackid 不可用（CONFIG_STACKTRACE 缺失、
// sysctl_perf_event_max_stack 过小等）时加载本对象，直方图/Top-K 照常工作。
//go:generate env BPF_CFLAGS_EXTRA=-DSENSOR_NO_STACKS bash ../../../bpf-generate.sh offcpu_nostack bpf/offcpu_kern.c

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/histolog"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/ksym"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
)

// Name 是探针标识。
const Name = "offcpu"

const (
	defaultInterval  = 15 * time.Second
	defaultThreshold = 10 * time.Millisecond
	topK             = 10
	// stackTopK 是 offcpu.stacks 制品内的阻塞栈条数上限（按累计阻塞时长降序）。
	stackTopK    = 16
	orphanFactor = 2
	// waitClassCount 必须与 BPF 侧 WAIT_CLASSES 一致（索引 0 = 未分类）。
	waitClassCount = 7
)

// waitClassNames 与 BPF 侧 WAIT_* 常量严格一一对应。
var waitClassNames = [waitClassCount]string{
	"unclassified",
	"interruptible",
	"uninterruptible",
	"killable",
	"frozen",
	"stopped",
	"other",
}

// waitClassName 返回等待类的稳定名称（越界归入 unclassified，不臆造）。
func waitClassName(c uint32) string {
	if int(c) >= len(waitClassNames) {
		return waitClassNames[0]
	}
	return waitClassNames[c]
}

// coreMaps 是有栈/无栈两种对象变体共有的 map 句柄；stacks/agg 在无栈变体
// 下为 nil。值类型复用有栈对象生成的 Go 结构（两种变体 C 侧布局一致）。
type coreMaps struct {
	hist     *ebpf.Map
	counters *ebpf.Map
	proc     *ebpf.Map
	start    *ebpf.Map
	config   *ebpf.Map
	stacks   *ebpf.Map
	agg      *ebpf.Map
}

// Probe 是 Off-CPU 探针。
type Probe struct {
	em            probes.Emitter
	interval      time.Duration
	threshold     time.Duration
	agentID       string
	cri           interface{ Labels(uint32) map[string]any } // 可选富化（避免包依赖环，见 SetContainerEnricher）
	reclaimActive bool                                       // reclaim 探针是否同进程运行（归因提示）
	ksyms         *ksym.Table                                // 内核栈符号化（internal/ksym，复用）

	mu       sync.Mutex
	links    []io.Closer
	core     coreMaps
	prog     *ebpf.Program // 当前加载的 tracepoint 程序（开销自观测，#83）
	stacksOn bool          // 当前加载的对象是否含内核栈采集
	cleanup  func() error
	degraded []string
	// pendingDegraded 是 Start 回退链记录、待首个聚合窗口发射的降级原因。
	// 不能在 Start 内直接发：见 flushPendingDegraded 注释（相位时序回归）。
	pendingDegraded string
	// stackDegradeWhy 是回退到无栈变体的**持久**原因（#65 quality 标注）。
	// pendingDegraded 只为首个窗口的 probe.status 一次性发射后即清空，而
	// stack_quality/stack_reason 需要每个窗口都带上——故单独留一份不清理。
	stackDegradeWhy string
	closed          bool
}

// New 构造探针；threshold 为计入阈值（<=0 取默认 10ms）。
func New(em probes.Emitter, interval, threshold time.Duration, agentID string) *Probe {
	if interval <= 0 {
		interval = defaultInterval
	}
	if threshold <= 0 {
		threshold = defaultThreshold
	}
	return &Probe{em: em, interval: interval, threshold: threshold, agentID: agentID, ksyms: ksym.Shared()}
}

// SetContainerEnricher 注入 CRI 富化器（#15；Start 前调用）。
// 参数类型为最小接口（Labels），避免探针包直接依赖 cri 包的实现细节。
func (p *Probe) SetContainerEnricher(r interface{ Labels(uint32) map[string]any }) {
	p.cri = r
}

// SetReclaimActive 标注 reclaim 探针是否在同进程运行（#16 等待原因归因提示；
// Start 前调用）。仅影响 offcpu.stacks 的 reclaim_note 文案，不做任何猜测归因。
func (p *Probe) SetReclaimActive(active bool) {
	p.reclaimActive = active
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
// 返回含栈图的主对象（预算按最坏情况核算；无栈变体占用更小）。
func (p *Probe) SpecForBudget() (*ebpf.CollectionSpec, error) { return loadOffcpu() }

// 加载/挂载注入点（单测桩；生产即 bpf2go 生成函数与 link.Tracepoint）。
// 拆出的目的：回退链的状态发射时序可脱离内核验证（矩阵 harness 按探针
// 首个 probe.status 相位判终态，见 flushPendingDegraded 注释）。
var (
	loadFullObj    = loadOffcpuObjects
	loadNoStackObj = loadOffcpu_nostackObjects
	// 返回 io.Closer（而非 link.Link）：link.Link 带 isLink() 不可外实现，
	// 测试桩只需 Close 语义（Close 路径也只调用 Close）。
	attachSwitch = func(prog *ebpf.Program) (io.Closer, error) {
		return link.Tracepoint("sched", "sched_switch", prog, nil)
	}
	putThreshold = func(m *ebpf.Map, ns uint64) error {
		return m.Put(uint32(0), ns)
	}
)

// Start 实现 probes.Probe：优先加载含内核栈的主对象；栈图/栈游走在该内核
// 不可用（创建失败或 verifier 拒绝）时降级加载无栈变体——直方图/进程 Top-K
// 不受影响。
//
// 状态发射契约（#16 回归，run 49121871966）：Start 内绝不发 probe.status。
// runner 的 statusProbe 在 Start 返回后发 phase=started（失败则 failed），
// 那必须是该探针的首个相位——矩阵 harness（manage 仓 phase_of）取首个
// 相位判终态，degraded 若先于 started 发出会被误判「窗口内状态缺失」。
// 回退降级原因改由 pendingDegraded 携带，在首个聚合窗口 flushPendingDegraded
// 发射（距 started 至少一个窗口，时序确定）；两步加载都失败则返回结构化
// error（含主对象与回退的双重原因）→ runner 发 failed。
func (p *Probe) Start(ctx context.Context) error {
	var (
		core       coreMaps
		prog       *ebpf.Program
		cleanup    func() error
		stacksOn   bool
		degradeWhy string
	)

	objs := &offcpuObjects{}
	if err := loadFullObj(objs, nil); err == nil {
		core = coreMaps{
			hist: objs.OffcpuHist, counters: objs.OffcpuCounters, proc: objs.OffcpuProc,
			start: objs.OffcpuStart, config: objs.OffcpuConfig,
			stacks: objs.OffcpuStacks, agg: objs.OffcpuAgg,
		}
		prog = objs.TpSwitch
		cleanup = objs.Close
		stacksOn = true
	} else {
		primaryErr := err
		alt := &offcpu_nostackObjects{}
		if err2 := loadNoStackObj(alt, nil); err2 != nil {
			// 两个变体都失败：结构化 failed，双重原因都带上（绝不静默）。
			return fmt.Errorf("load BPF objects: %w (no-stack fallback also failed: %v)", primaryErr, err2)
		}
		core = coreMaps{
			hist: alt.OffcpuHist, counters: alt.OffcpuCounters, proc: alt.OffcpuProc,
			start: alt.OffcpuStart, config: alt.OffcpuConfig,
		}
		prog = alt.TpSwitch
		cleanup = alt.Close
		degradeWhy = "kernel stack capture unsupported: " + primaryErr.Error() +
			" (running histogram/top-K without kernel blocking stacks)"
	}

	if err := putThreshold(core.config, uint64(p.threshold.Nanoseconds())); err != nil {
		_ = cleanup()
		return fmt.Errorf("set offcpu_config: %w", err)
	}
	l, err := attachSwitch(prog)
	if err != nil {
		_ = cleanup()
		return fmt.Errorf("attach sched:sched_switch: %w", err)
	}

	p.mu.Lock()
	p.links = append(p.links, l)
	p.core = core
	p.prog = prog
	p.stacksOn = stacksOn
	p.cleanup = cleanup
	p.pendingDegraded = degradeWhy
	p.stackDegradeWhy = degradeWhy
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
	if p.cleanup != nil {
		if err := p.cleanup(); err != nil {
			errs = append(errs, err.Error())
		}
		p.cleanup = nil
	}
	p.core = coreMaps{}
	p.prog = nil
	if len(errs) > 0 {
		return fmt.Errorf("close offcpu probe: %s", strings.Join(errs, "; "))
	}
	return nil
}

// recordDegraded 记录降级原因（probe.status phase=degraded + 每窗口 stats 透出）。
func (p *Probe) recordDegraded(reason string) {
	p.mu.Lock()
	p.degraded = append(p.degraded, reason)
	p.mu.Unlock()
	if p.em != nil {
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe": Name, "phase": "degraded", "reason": reason,
		})
	}
}

// flushPendingDegraded 在首个聚合窗口发射 Start 回退链记录的降级原因。
//
// 时序硬约束（#16 回归，矩阵 run 49121871966）：矩阵 harness 的 phase_of
// 取该探针**首个** probe.status 的相位判终态（started/failed/skipped），
// degraded 先于 started 发出即被误判「窗口内状态缺失」。runner 的 started
// 在 Start 返回后立即发射，而首个聚合窗口距 Start 返回 ≥ 一个 interval
// （≥10s），此处发射必然晚于 started，时序确定。幂等：只发一次。
func (p *Probe) flushPendingDegraded() {
	p.mu.Lock()
	reason := p.pendingDegraded
	p.pendingDegraded = ""
	p.mu.Unlock()
	if reason != "" {
		p.recordDegraded(reason)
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
			// 先发降级原因（保证进入本窗口 stats 的 degraded 字段之前已留痕）。
			p.flushPendingDegraded()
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

// stackAgg 是一条已符号化的阻塞栈聚合（offcpu.stacks 制品条目）。
type stackAgg struct {
	PID       uint32
	Comm      string
	WaitClass uint32
	Count     uint64
	TotalNS   uint64
	MaxNS     uint64
	StackID   int32  // 栈图 id（选择 Top-K 用；栈文本延迟折叠，#52 第四轮）
	Stack     string // 根在前 folded 链（root;...;leaf），仅 Top-K 条目在发射前填充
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

	// 栈采集质量与等待类分布（与 BPF counters 同步；无栈变体下栈计数为 0）。
	StackOK   uint64
	StackErr  uint64
	AggFull   uint64
	WaitNs    [waitClassCount]uint64
	WaitCnt   [waitClassCount]uint64
	Stacks    []stackAgg
	StackMiss uint64 // 聚合项查不到栈（清图竞态/哈希覆盖，如实计数）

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

// topStackIndexes 返回按 (TotalNS 降序, pid 升序, stackid 升序) 的前 k 个下标。
// 排序键不含栈文本：栈折叠（ksym 二分+字符串拼接）延迟到 Top-K 选择之后
// 才做（#52 第四轮，O(agg 全量) fold → O(16)），选择阶段拿不到 folded 文本；
// stackid 在窗口内与栈内容一一对应，作平局裁决与原「按栈文本」同样确定。
func topStackIndexes(all []stackAgg, k int) []int {
	idx := make([]int, len(all))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool {
		x, y := all[idx[a]], all[idx[b]]
		if x.TotalNS != y.TotalNS {
			return x.TotalNS > y.TotalNS
		}
		if x.PID != y.PID {
			return x.PID < y.PID
		}
		return x.StackID < y.StackID
	})
	if k > 0 && len(idx) > k {
		idx = idx[:k]
	}
	return idx
}

// topStacks 按累计阻塞时长降序取前 k（同量按 pid 升序，稳定可测）。
func topStacks(all []stackAgg, k int) []stackAgg {
	if k <= 0 {
		return all
	}
	idx := topStackIndexes(all, k)
	out := make([]stackAgg, len(idx))
	for i, j := range idx {
		out[i] = all[j]
	}
	return out
}

// ---- 内核栈符号化 ----

// foldKernelStack 把 stackmap 地址序列折叠为 folded 文本。
// 栈图 ips[0] 为最内层帧；flamegraph folded 约定根在前，故反转输出。
// 符号化经 ksym（/proc/kallsyms）；不可解析的帧如实输出十六进制。
func foldKernelStack(t *ksym.Table, ips []uint64) string {
	frames := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip == 0 {
			break // 栈尾（未使用槽位为 0）
		}
		sym, ok, err := t.Resolve(ip)
		if err == nil && ok {
			frames = append(frames, sym)
		} else {
			frames = append(frames, fmt.Sprintf("0x%x", ip))
		}
	}
	// 栈游走可能把同一帧记两次（tracepoint 入口 + 被追踪函数）：相邻同址帧
	// 合并，避免 folded/pprof 出现虚假自递归。
	if n := len(frames); n > 1 {
		out := frames[:1]
		for _, f := range frames[1:] {
			if f != out[len(out)-1] {
				out = append(out, f)
			}
		}
		frames = out
	}
	if len(frames) == 0 {
		return "(no stack)"
	}
	for i, j := 0, len(frames)-1; i < j; i, j = i+1, j-1 {
		frames[i], frames[j] = frames[j], frames[i]
	}
	return strings.Join(frames, ";")
}

// ---- 采集 ----

func (p *Probe) collect(now time.Time) (window, error) {
	p.mu.Lock()
	core := p.core
	p.mu.Unlock()
	if core.hist == nil {
		return newWindow(), fmt.Errorf("probe not started")
	}
	w := window{WindowStart: now.Add(-p.interval), WindowEnd: now,
		Hist: make([]uint64, histolog.MaxSlots), Procs: map[uint32]procOff{}}
	p.mu.Lock()
	w.Degraded = append([]string(nil), p.degraded...)
	p.mu.Unlock()

	var perCPUHist []offcpuOffcpuHist
	if err := core.hist.Lookup(uint32(0), &perCPUHist); err != nil {
		return w, fmt.Errorf("lookup offcpu_hist: %w", err)
	}
	for _, h := range perCPUHist {
		for i := 0; i < histolog.MaxSlots && i < len(h.Slots); i++ {
			w.Hist[i] += h.Slots[i]
		}
	}
	zeroH := make([]offcpuOffcpuHist, len(perCPUHist))
	if err := core.hist.Put(uint32(0), zeroH); err != nil {
		return w, fmt.Errorf("reset offcpu_hist: %w", err)
	}

	var perCPUCnt []offcpuOffcpuCounters
	if err := core.counters.Lookup(uint32(0), &perCPUCnt); err != nil {
		return w, fmt.Errorf("lookup offcpu_counters: %w", err)
	}
	for _, c := range perCPUCnt {
		w.SwitchOut += c.SwitchOut
		w.SwitchIn += c.SwitchIn
		w.InNoStart += c.InNoStart
		w.StartFull += c.StartFull
		w.Counted += c.Counted
		w.Preempt += c.Preempt
		w.StackOK += c.StackOk
		w.StackErr += c.StackErr
		w.AggFull += c.AggFull
		for i := 0; i < waitClassCount && i < len(c.WaitNs); i++ {
			w.WaitNs[i] += c.WaitNs[i]
			w.WaitCnt[i] += c.WaitCnt[i]
		}
	}
	zeroC := make([]offcpuOffcpuCounters, len(perCPUCnt))
	if err := core.counters.Put(uint32(0), zeroC); err != nil {
		return w, fmt.Errorf("reset offcpu_counters: %w", err)
	}

	// 进程级聚合快照并清空：优先批量查删（#52 第二轮——每批一次 bpf(2)，
	// 替代逐键 GET_NEXT_KEY/LOOKUP+DELETE，TCG 档系统调用次数收敛）；
	// 批量不可用时回退原逐键路径（语义一致）。
	var pid uint32
	procDrained, err := probes.DrainBatch(core.proc, func(k uint32, po offcpuOffcpuProc) error {
		w.Procs[k] = procOff{Comm: commString(po.Comm), Count: po.Count, TotalNS: po.TotalNs, MaxNS: po.MaxNs}
		w.ProcKeys = append(w.ProcKeys, k)
		return nil
	})
	if err != nil {
		return w, fmt.Errorf("clear offcpu_proc: %w", err)
	}
	if !procDrained {
		var po offcpuOffcpuProc
		iter := core.proc.Iterate()
		for iter.Next(&pid, &po) {
			w.Procs[pid] = procOff{Comm: commString(po.Comm), Count: po.Count, TotalNS: po.TotalNs, MaxNS: po.MaxNs}
			w.ProcKeys = append(w.ProcKeys, pid)
		}
		if err := iter.Err(); err != nil {
			return w, fmt.Errorf("iterate offcpu_proc: %w", err)
		}
		for _, k := range w.ProcKeys {
			if err := core.proc.Delete(k); err != nil && !isNotFound(err) {
				return w, fmt.Errorf("clear offcpu_proc[%d]: %w", k, err)
			}
		}
	}
	w.Top = topOff(w.Procs, topK)

	// 阻塞栈聚合读取（有栈变体）：解析 → 符号化；读完清空栈图，
	// 避免哈希槽位被历史栈占满后新栈 -E2BIG。
	if core.agg != nil {
		entries, miss, err := p.readAgg(core)
		if err != nil {
			return w, err
		}
		w.Stacks = entries
		w.StackMiss = miss
	}

	// 孤儿切出快照清扫（TTL 2×窗口；配对时已删除，剩余为真切出未切回）。
	// 扫描（只要值）与删除（子集）都走批量；任一不可用即回退逐键路径。
	mono, err := kernelMonotonicNS()
	if err != nil {
		return w, fmt.Errorf("read CLOCK_MONOTONIC: %w", err)
	}
	var cutoff uint64
	if mono > uint64(orphanFactor)*uint64(p.interval.Nanoseconds()) {
		cutoff = mono - uint64(orphanFactor)*uint64(p.interval.Nanoseconds())
	}
	var st offcpuOffcpuStart
	sweepDone, err := probes.ScanBatch(core.start, func(k uint32, v offcpuOffcpuStart) error {
		if cutoff > 0 && v.Ts > 0 && v.Ts < cutoff {
			w.OrphanPIDs = append(w.OrphanPIDs, k)
		}
		return nil
	})
	if err != nil {
		return w, fmt.Errorf("sweep offcpu_start: %w", err)
	}
	if !sweepDone {
		// ScanBatch 不删条目：半途失败会让已扫到的孤儿在回退全量重扫时
		// 重复计入，先清空再走原路径。
		w.OrphanPIDs = w.OrphanPIDs[:0]
		sweep := core.start.Iterate()
		for sweep.Next(&pid, &st) {
			if cutoff > 0 && st.Ts > 0 && st.Ts < cutoff {
				w.OrphanPIDs = append(w.OrphanPIDs, pid)
			}
		}
		if err := sweep.Err(); err != nil {
			return w, fmt.Errorf("iterate offcpu_start: %w", err)
		}
	}
	delDone, err := probes.DeleteBatchKeys(core.start, w.OrphanPIDs)
	if err != nil {
		return w, fmt.Errorf("clear orphan offcpu_start: %w", err)
	}
	if !delDone {
		for _, k := range w.OrphanPIDs {
			if err := core.start.Delete(k); err != nil && !isNotFound(err) {
				return w, fmt.Errorf("clear orphan offcpu_start[%d]: %w", k, err)
			}
		}
	}
	w.OrphansCleaned = uint64(len(w.OrphanPIDs))
	return w, nil
}

// readAgg 读取阻塞栈聚合并符号化；随后清空栈图（见 collect 注释）。
// 聚合表「取值 + 整表清零」合并为一次批量查删（#52 第二轮：每批一次
// bpf(2)）；批量不可用时回退原逐键路径（取值遍历 + collectKeys 清表）。
func (p *Probe) readAgg(core coreMaps) ([]stackAgg, uint64, error) {
	var (
		entries []stackAgg
		miss    uint64
	)
	aggEntry := func(key offcpuOffcpuAggKey, val offcpuOffcpuAgg) error {
		// 存在性检查（miss 计数与「无栈不入列」语义与原路径一致），但不折叠：
		// 栈文本只为发射的 Top-K 需要，折叠推迟到 Top-K 选择之后（#52 第四轮，
		// 每窗口 fold 从 agg 全量降到 16 条——ksym 二分+字符串拼接是 TCG 下
		// 贵的 memmove/字符串大头之一）。
		var ips [127]uint64
		if err := core.stacks.Lookup(uint32(key.Stackid), &ips); err != nil {
			miss++
			return nil
		}
		entries = append(entries, stackAgg{
			PID:       key.Pid,
			Comm:      commString(val.Comm),
			WaitClass: key.WaitClass,
			Count:     val.Count,
			TotalNS:   val.TotalNs,
			MaxNS:     val.MaxNs,
			StackID:   key.Stackid,
		})
		return nil
	}
	// 批量路径已删除的条目其数据已进 entries，回退只扫剩余条目——union
	// 恰好全量，无需回滚（与 ScanBatch 的孤儿扫描不同）。
	drained, err := probes.DrainBatch(core.agg, aggEntry)
	if err != nil {
		return nil, 0, fmt.Errorf("drain offcpu_agg: %w", err)
	}
	if !drained {
		var (
			key offcpuOffcpuAggKey
			val offcpuOffcpuAgg
		)
		iter := core.agg.Iterate()
		for iter.Next(&key, &val) {
			if err := aggEntry(key, val); err != nil {
				return nil, 0, err
			}
		}
		if err := iter.Err(); err != nil {
			return nil, 0, fmt.Errorf("iterate offcpu_agg: %w", err)
		}
		// 聚合表整表清零（HASH 全删；窗口内新事件下一窗口重聚）。清表只按
		// 键扫（collectKeys），不重读 value——回退路径的纯开销下限。
		keys, err := collectKeys[offcpuOffcpuAggKey](core.agg)
		if err != nil {
			return nil, 0, fmt.Errorf("iterate offcpu_agg for clear: %w", err)
		}
		for _, ck := range keys {
			if err := core.agg.Delete(ck); err != nil && !isNotFound(err) {
				return nil, 0, fmt.Errorf("clear offcpu_agg: %w", err)
			}
		}
	}
	// 只为实际发射的 Top-K 栈做符号化（#52 第四轮）：选择只依赖
	// TotalNS/PID/StackID，无需 folded 文本；栈图此时还没清空，re-lookup
	// 拿到的仍是本窗口内容（栈图条目只增不改，drain 时已查到成功的 id
	// 此处必然还在），16 次 fold 替代原 agg 全量 fold。
	for _, i := range topStackIndexes(entries, stackTopK) {
		var ips [127]uint64
		if err := core.stacks.Lookup(uint32(entries[i].StackID), &ips); err != nil {
			continue // 理论竞态（不应发生）：Stack 留空，drain 时 miss 已如实计数
		}
		entries[i].Stack = foldKernelStack(p.ksyms, ips[:])
	}
	// 栈图清空（在聚合读取之后，读取→清空间的新切出栈可能查不到，已计 miss）。
	// 批量查删一次 syscall 一批；不可用回退 collectKeys 逐键（value 只按键
	// 扫，避免每条 1KB 拷贝）。
	stacksDrained, err := probes.DrainBatch(core.stacks, func(uint32, [127]uint64) error { return nil })
	if err != nil {
		return nil, 0, fmt.Errorf("drain offcpu_stacks: %w", err)
	}
	if !stacksDrained {
		stackKeys, err := collectKeys[uint32](core.stacks)
		if err != nil {
			return nil, 0, fmt.Errorf("iterate offcpu_stacks: %w", err)
		}
		for _, id := range stackKeys {
			if err := core.stacks.Delete(id); err != nil && !isNotFound(err) {
				return nil, 0, fmt.Errorf("clear offcpu_stacks[%d]: %w", id, err)
			}
		}
	}
	return entries, miss, nil
}

// collectKeys 遍历 map 的全部键但不读取 value（BPF_MAP_GET_NEXT_KEY 逐键
// 走一遍；空表首键即 ErrKeyNotExist）。仅供「清表只要键」的窗口路径使用：
// 语义与 Iterate 收集键完全一致，省掉每条一次的 value 读取与拷贝。
func collectKeys[K any](m *ebpf.Map) ([]K, error) {
	var (
		keys  []K
		cur   K
		first = true
	)
	for {
		var next K
		var err error
		if first {
			err = m.NextKey(nil, &next)
			first = false
		} else {
			err = m.NextKey(cur, &next)
		}
		if isNotFound(err) {
			return keys, nil
		}
		if err != nil {
			return nil, err
		}
		keys = append(keys, next)
		cur = next
	}
}

// ---- 发射（仅本地记录；bpf-event/v1 尚无 offcpu kind，见包注释） ----

func (p *Probe) emit(w window) {
	windowS := w.WindowEnd.Sub(w.WindowStart).Seconds()
	if windowS <= 0 {
		windowS = p.interval.Seconds()
	}
	waitNs := make(map[string]uint64, waitClassCount)
	waitCnt := make(map[string]uint64, waitClassCount)
	for i, name := range waitClassNames {
		if w.WaitNs[i] > 0 || w.WaitCnt[i] > 0 {
			waitNs[name] = w.WaitNs[i]
			waitCnt[name] = w.WaitCnt[i]
		}
	}
	// #65：CONFIG_STACKTRACE 缺失（或栈图被拒）回退无栈变体时，栈这一维
	// 显式标 unsupported + 原因——直方图/Top-K 仍是 valid 数据，绝不把
	// 「没有栈」混成「栈没问题」，也绝不伪造栈内容。
	stackQuality := features.QualityValid
	stackReason := ""
	if !p.stacksOn {
		stackQuality = features.QualityUnsupported
		stackReason = p.stackDegradeWhy
	}
	_ = p.em.EmitSensorRecord("offcpu.stats", map[string]any{
		"probe":                 Name,
		"window_start":          w.WindowStart.UTC().Format(timeLayout),
		"window_end":            w.WindowEnd.UTC().Format(timeLayout),
		"window_s":              windowS,
		"threshold_ms":          p.threshold.Seconds() * 1000,
		"switch_out":            w.SwitchOut,
		"switch_in":             w.SwitchIn,
		"in_no_start":           w.InNoStart,
		"start_full":            w.StartFull,
		"counted":               w.Counted,
		"preempt":               w.Preempt,
		"stack_ok":              w.StackOK,
		"stack_err":             w.StackErr,
		"agg_full":              w.AggFull,
		"stack_capture_enabled": p.stacksOn,
		"stack_quality":         stackQuality,
		"stack_reason":          stackReason,
		"wait_ns":               waitNs,
		"wait_count":            waitCnt,
		"orphans_cleaned":       w.OrphansCleaned,
		"degraded":              w.Degraded,
	})
	if len(w.Top) > 0 {
		top := make([]map[string]any, 0, len(w.Top))
		for _, t := range w.Top {
			entry := map[string]any{
				"pid": t.PID, "comm": t.Comm,
				"count": t.Count, "total_ns": t.TotalNS, "max_ns": t.MaxNS,
			}
			// #61：Top 条目按自己的 pid 并入容器标签（未解析则不合入）。
			probes.MergeContainerLabels(entry, p.cri, t.PID)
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
	if len(w.Stacks) > 0 {
		p.emitStacks(w, windowS)
	}
}

// emitStacks 发射 offcpu.stacks 制品（folded 文本 + 结构化条目）。
// 与 profile.artifact 同口径上报 artifact_ref / 制品字节数 / 窗口实际时长 /
// 采集丢失计数；等待类与 reclaim 归因边界如实标注，绝不臆造具体原因。
func (p *Probe) emitStacks(w window, windowS float64) {
	top := topStacks(w.Stacks, stackTopK)
	stacks := make([]map[string]any, 0, len(top))
	var folded strings.Builder
	for _, s := range top {
		entry := map[string]any{
			"pid":           s.PID,
			"comm":          s.Comm,
			"wait_class":    waitClassName(s.WaitClass),
			"wait_class_id": s.WaitClass,
			"count":         s.Count,
			"total_ns":      s.TotalNS,
			"max_ns":        s.MaxNS,
			"stack":         s.Stack,
		}
		// #61：阻塞栈条目按自己的 pid 并入容器标签（未解析则不合入）。
		probes.MergeContainerLabels(entry, p.cri, s.PID)
		stacks = append(stacks, entry)
		fmt.Fprintf(&folded, "%s;%s %d\n", s.Comm, s.Stack, s.Count)
	}
	_ = p.em.EmitSensorRecord("offcpu.stacks", map[string]any{
		"probe":        Name,
		"window_start": w.WindowStart.UTC().Format(timeLayout),
		"window_end":   w.WindowEnd.UTC().Format(timeLayout),
		"window_s":     windowS,
		"artifact_ref": fmt.Sprintf("offcpu-stacks-%d", time.Now().UnixNano()),
		// 制品大小（folded 文本字节数）与条目上限截断如实上报（验收 3 口径）。
		"artifact_bytes":  folded.Len(),
		"symbolization":   "kernel=kallsyms",
		"stack_captured":  w.StackOK,
		"stack_loss":      w.StackErr + w.StackMiss + w.AggFull,
		"stack_err":       w.StackErr,
		"stack_missing":   w.StackMiss,
		"agg_full":        w.AggFull,
		"stack_truncated": len(w.Stacks) - len(top),
		"stacks":          stacks,
		"folded":          folded.String(),
		"reclaim_note":    reclaimNote(p.reclaimActive),
		"degraded":        w.Degraded,
	})
}

// reclaimNote 如实说明 direct-reclaim 归因边界（不猜测、不伪造）。
func reclaimNote(active bool) string {
	if active {
		return "reclaim probe running in the same process: correlate uninterruptible/killable wait windows with reclaim records for direct-reclaim attribution"
	}
	return "reclaim probe not running: direct-reclaim attribution unavailable; uninterruptible/killable waits may include direct reclaim"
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
	// nil 不是「键不存在」：按键扫表的路径会把成功（nil）直接传进来，
	// 这里必须先挡掉，否则 err.Error() 空指针解引用（#52 实测踩中）。
	if err == nil {
		return false
	}
	return err == ebpf.ErrKeyNotExist || strings.Contains(err.Error(), "key does not exist")
}

func kernelMonotonicNS() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec), nil
}
