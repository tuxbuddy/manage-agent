// Package anomaly 实现内核异常事件探针（manage-agent#73）：hungtask 与
// softlockup——整机假死/无响应类故障的第一现场信号。
//
// 事件源（对齐华佗 core/events/system_{hungtask,softlockup}.go）：
//   - hungtask：sched:sched_process_hang 经典 tracepoint（检测器每次上报
//     被卡任务触发，entry 即被卡任务的 tid/comm；4.19–6.6 布局一致，无 BTF
//     依赖）。挂载前按 /proc/sys/kernel/hung_task_timeout_secs 判定：
//     文件缺失 = 内核未编译 CONFIG_DETECT_HUNG_TASK、值 0 = 管理员禁用，
//     两种情况都不挂载并给出结构化原因（华佗同款判定）。
//   - softlockup：fentry/add_taint 过滤 TAINT_SOFTLOCKUP（软死锁检测器的
//     内核落点）；fentry 需要内核 ≥5.5 + BTF，缺失/挂载失败 → 仅 hungtask
//     继续运行（结构化降级，绝不伪造软死锁事件）。选 fentry 而非 kprobe：
//     PT_REGS_PARM1 需要 __TARGET_ARCH 编译期锚定，与本仓单产物 .o 跨
//     x86/arm64 入库的构建约定冲突（fentry 参数取自 u64 ctx 数组，架构无关）。
//
// 输出（bpf-event/v1 契约，逐条 value=1 计数——重复上报按多次计数，与
// 华佗语义一致）：
//   - kernel.hung_task：labels 带被卡任务 pid（tid）/comm/cpu，tgid 经
//     /proc/<tid>/status 补全（补不到则缺省，绝不把 tid 冒充 tgid，
//     enrichment=unresolved 如实标注），容器归属按 tid 解析
//     （/proc/<tid>/cgroup 与线程同 cgroup，未解析不合入）；
//   - kernel.softlockup：labels 带当前任务 tgid/comm/cpu，
//     attribution=best-effort（事件时占用 CPU 的上下文，非确定持锁者）。
//
// 降级路径（降级矩阵，纯逻辑在 planHungTask / sourcePlan）：
//   - 无 BPF syscall / tracepoint / ringbuf → 探针 unsupported（结构化原因）；
//   - hungtask 源不可用（sysctl 判定 / 挂载失败）→ 仅 softlockup；
//   - softlockup 源不可用（无 BTF/fentry）→ 仅 hungtask；
//   - 两源皆失 → 探针启动失败（结构化原因，不空转）。
//
// 事件驱动零常态开销：两挂载点只在检测器触发时执行；per-CPU 计数窗口
// 读取进 anomaly.stats（hung_tasks/softlockups/event_dropped 可观测）。
// Close 卸载全部 link/program/map。
package anomaly

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
)

//go:generate bash ../../../bpf-generate.sh anomaly bpf/anomaly_kern.c

// Name 是探针标识（与 features.DefaultRequirements 一致）。
const Name = "kernel_anomaly"

// 契约 kind（unit=count，逐条 value=1）。
const (
	KindHungTask   = "kernel.hung_task"
	KindSoftlockup = "kernel.softlockup"
)

const defaultInterval = 15 * time.Second

// hungTaskSysctlPath 是内核 hung_task 检测器开关（华佗同款判定路径）。
const hungTaskSysctlPath = "/proc/sys/kernel/hung_task_timeout_secs"

// 事件类型（与 C 侧 ANOMALY_* 常量一致）。
const (
	typeHungTask   = 1
	typeSoftlockup = 2
)

// sourcePlan 是两事件源的挂载状态（降级矩阵输入，纯数据供单测）。
type sourcePlan struct {
	HungTask   bool
	SoftLockup bool
}

// usable 返回是否至少一个事件源可用（皆失 = 探针不可运行）。
func (s sourcePlan) usable() bool { return s.HungTask || s.SoftLockup }

// onOff 把挂载状态转成 stats 里的稳定字符串。
func onOff(v bool) string {
	if v {
		return "attached"
	}
	return "unsupported"
}

// Probe 是内核异常事件探针。
type Probe struct {
	em       probes.Emitter
	interval time.Duration
	agentID  string
	rep      features.Report
	cri      probes.ContainerEnricher    // 可选容器富化（#61，nil = 未启用）
	tgidOf   func(uint32) (uint32, bool) // tid→tgid 补全（默认 /proc，测试可注入）
	sources  sourcePlan                  // 两事件源挂载状态（Start 前为零值）
	hungTO   int                         // hung_task_timeout_secs（0=未知/禁用）
	hungWhy  string                      // hungtask 源不可用原因（""=可用）
	softWhy  string                      // softlockup 源不可用原因（""=可用）

	mu         sync.Mutex
	objs       *anomalyObjects
	links      []link.Link
	ringReader *ringbuf.Reader
	closed     bool
}

// SetContainerEnricher 注入 CRI 容器元数据富化器（#61；Start 前调用）。
func (p *Probe) SetContainerEnricher(e probes.ContainerEnricher) { p.cri = e }

// New 构造探针。
func New(em probes.Emitter, interval time.Duration, agentID string) *Probe {
	if interval <= 0 {
		interval = defaultInterval
	}
	return &Probe{em: em, interval: interval, agentID: agentID, tgidOf: resolveTGID}
}

// Name 实现 probes.Probe。
func (p *Probe) Name() string { return Name }

// SpecForBudget 实现 probes.BudgetSpecProvider（#14 map 内存预算核算）。
func (p *Probe) SpecForBudget() (*ebpf.CollectionSpec, error) { return loadAnomaly() }

// Check 实现 probes.Probe：需要 bpf(2)、tracepoint 与 ringbuf。
// fentry（softlockup 源）不在门禁里——缺失只降级 softlockup 子路径，
// hungtask（经典 tracepoint）照常工作，探针仍启用。
func (p *Probe) Check(rep features.Report) probes.Decision {
	p.rep = rep
	var reasons []string
	if !rep.Supports(features.CheckBPFSyscall) {
		reasons = append(reasons, features.CheckBPFSyscall+": "+rep.Reason(features.CheckBPFSyscall))
	}
	if !rep.Supports(features.CheckTracepoint) {
		reasons = append(reasons, features.CheckTracepoint+": "+rep.Reason(features.CheckTracepoint))
	}
	if !rep.Supports(features.CheckRingbuf) {
		reasons = append(reasons, features.CheckRingbuf+": "+rep.Reason(features.CheckRingbuf))
	}
	if len(reasons) > 0 {
		return probes.Decision{Enabled: false, Reason: strings.Join(reasons, "; ")}
	}
	return probes.Decision{Enabled: true, Transport: features.TransportRingbuf}
}

// Start 实现 probes.Probe：加载对象、按降级矩阵挂载两事件源、启动采集。
// 两源皆失时探针启动失败（结构化原因），不进入空转。
func (p *Probe) Start(ctx context.Context) error {
	objs := &anomalyObjects{}
	if err := loadAnomalyObjects(objs, nil); err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}
	fail := func(err error) error {
		_ = objs.Close()
		return err
	}

	// hungtask 源：sysctl 判定 → 挂 sched:sched_process_hang。
	try, timeoutS, why := planHungTask(mustReadFile(hungTaskSysctlPath))
	p.hungTO = timeoutS
	hungOK := false
	if try {
		if l, err := link.Tracepoint("sched", "sched_process_hang", objs.TpSchedProcessHang, nil); err == nil {
			p.appendLink(l)
			hungOK = true
			why = ""
		} else {
			why = fmt.Sprintf("sched:sched_process_hang 挂载失败（%v）", err)
		}
	}
	if !hungOK {
		p.hungWhy = why
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe": Name, "phase": "degraded", "source": "hung_task", "reason": why,
		})
	}

	// softlockup 源：fentry/add_taint（需 ≥5.5 + BTF）。
	softOK := false
	if l, err := link.AttachTracing(link.TracingOptions{
		AttachType: ebpf.AttachTraceFEntry,
		Program:    objs.FentryAddTaint,
	}); err == nil {
		p.appendLink(l)
		softOK = true
	} else {
		p.softWhy = fmt.Sprintf("fentry/add_taint 挂载失败（%v）：softlockup 源需内核 ≥5.5 + CONFIG_DEBUG_INFO_BTF", err)
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe": Name, "phase": "degraded", "source": "softlockup", "reason": p.softWhy,
		})
	}

	p.sources = sourcePlan{HungTask: hungOK, SoftLockup: softOK}
	if !p.sources.usable() {
		return fail(fmt.Errorf("无可用内核异常事件源（hung_task: %s；softlockup: %s）",
			nullReason(p.hungWhy), nullReason(p.softWhy)))
	}

	rd, err := ringbuf.NewReader(objs.EventsMap)
	if err != nil {
		p.closeAll()
		return fmt.Errorf("ringbuf reader: %w", err)
	}
	p.mu.Lock()
	p.objs = objs
	p.ringReader = rd
	p.mu.Unlock()

	go p.drainEvents(ctx)
	go p.run(ctx)
	return nil
}

// nullReason 把空原因显示为占位（错误信息可读性）。
func nullReason(s string) string {
	if s == "" {
		return "可用"
	}
	return s
}

// appendLink 记录挂载点（Start 单线程，锁仅防 Close 竞态）。
func (p *Probe) appendLink(l link.Link) {
	p.mu.Lock()
	p.links = append(p.links, l)
	p.mu.Unlock()
}

// mustReadFile 读文件（失败返回 err，交由 planHungTask 给结构化原因）。
func mustReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// Close 实现 probes.Probe：卸载全部 link/program/map 与事件读取器（幂等）。
func (p *Probe) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	if p.ringReader != nil {
		_ = p.ringReader.Close()
		p.ringReader = nil
	}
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
		return fmt.Errorf("close anomaly probe: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (p *Probe) closeAll() { _ = p.Close() }

// drainEvents 持续排空异常事件流（事件极低频，单 goroutine 足够）。
func (p *Probe) drainEvents(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		p.mu.Lock()
		rd := p.ringReader
		p.mu.Unlock()
		if rd == nil {
			return
		}
		rec, err := rd.Read()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			_ = p.em.EmitSensorRecord("probe.status", map[string]any{
				"probe": Name, "phase": "event-read-error", "reason": err.Error(),
			})
			return
		}
		p.handleEvent(rec.RawSample)
	}
}

// handleEvent 解码并发射单条契约事件（value=1，重复上报按多次计数）。
func (p *Probe) handleEvent(raw []byte) {
	evt, err := decodeEvent(raw)
	if err != nil {
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe": Name, "phase": "event-decode-error", "reason": err.Error(),
		})
		return
	}
	now := bpfevent.NowRFC3339UTC()
	base := map[string]any{
		"pid":         evt.Pid,
		"comm":        evt.Comm,
		"cpu":         evt.Cpu,
		"observed_at": now,
		"quality":     features.QualityValid,
		"agent_id":    p.agentID,
	}
	switch evt.Type {
	case typeHungTask:
		base["detector"] = "hung_task"
		// tid → tgid 经 /proc 补全：补不到就缺省（绝不把 tid 冒充 tgid）。
		if tgid, ok := p.tgidOf(evt.Pid); ok {
			base["tgid"] = tgid
			base["enrichment"] = "procfs"
		} else {
			base["enrichment"] = "unresolved"
		}
		// 被卡线程的容器归属（/proc/<tid>/cgroup；未解析不合入，绝不猜测）。
		probes.MergeContainerLabels(base, p.cri, evt.Pid)
		if err := p.em.EmitEvent(KindHungTask, 1, bpfevent.EventOptions{Labels: base}); err != nil {
			_ = p.em.EmitSensorRecord("probe.status", map[string]any{
				"probe": Name, "phase": "emit-error", "reason": err.Error(),
			})
		}
	case typeSoftlockup:
		base["detector"] = "softlockup"
		// 事件时占用 CPU 的上下文 = best-effort 疑似持锁者（非确定归因）。
		base["attribution"] = "best-effort"
		base["enrichment"] = "kernel"
		probes.MergeContainerLabels(base, p.cri, evt.Pid)
		if err := p.em.EmitEvent(KindSoftlockup, 1, bpfevent.EventOptions{Labels: base}); err != nil {
			_ = p.em.EmitSensorRecord("probe.status", map[string]any{
				"probe": Name, "phase": "emit-error", "reason": err.Error(),
			})
		}
	default:
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe": Name, "phase": "event-decode-error",
			"reason": fmt.Sprintf("未知事件类型 %d（C 结构漂移？）", evt.Type),
		})
	}
}

// run 是采集主循环：窗口读取 per-CPU 计数并清零（事件流独立排空）。
func (p *Probe) run(ctx context.Context) {
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.mu.Lock()
			objs := p.objs
			p.mu.Unlock()
			if objs == nil {
				continue
			}
			var cnt []anomalyAnomalyCounters
			if err := objs.AnomalyCounters.Lookup(uint32(0), &cnt); err != nil {
				_ = p.em.EmitSensorRecord("probe.status", map[string]any{
					"probe": Name, "phase": "collect-error", "reason": err.Error(),
				})
				continue
			}
			var agg anomalyAnomalyCounters
			for _, c := range cnt {
				agg.HungTasks += c.HungTasks
				agg.Softlockups += c.Softlockups
				agg.EventDropped += c.EventDropped
			}
			zero := make([]anomalyAnomalyCounters, len(cnt))
			if err := objs.AnomalyCounters.Put(uint32(0), zero); err != nil {
				_ = p.em.EmitSensorRecord("probe.status", map[string]any{
					"probe": Name, "phase": "collect-error", "reason": err.Error(),
				})
				continue
			}
			_ = p.em.EmitSensorRecord("anomaly.stats", map[string]any{
				"probe":               Name,
				"window_s":            p.interval.Seconds(),
				"hung_tasks":          agg.HungTasks,
				"softlockups":         agg.Softlockups,
				"event_dropped":       agg.EventDropped,
				"hung_task_source":    onOff(p.sources.HungTask),
				"softlockup_source":   onOff(p.sources.SoftLockup),
				"hung_task_timeout_s": p.hungTO,
				"hung_task_reason":    p.hungWhy,
				"softlockup_reason":   p.softWhy,
			})
		}
	}
}

// ---- 降级判定与补全（纯逻辑，供单测） ----

// planHungTask 依据 /proc/sys/kernel/hung_task_timeout_secs 判定是否尝试挂
// hungtask 源（华佗同款判定；纯函数供单测）：
//   - 读取失败 → 内核未编译 CONFIG_DETECT_HUNG_TASK（检测器与 tracepoint
//     都不存在），源不可用；
//   - 值为 0 → 管理员已禁用检测（挂了也不会有事件），源不可用；
//   - 值 > 0 → 检测周期秒数，尝试挂载。
func planHungTask(content []byte, err error) (try bool, timeoutS int, reason string) {
	if err != nil {
		return false, 0, "内核未编译 CONFIG_DETECT_HUNG_TASK（" + hungTaskSysctlPath +
			" 不存在），hungtask 源不可用"
	}
	text := strings.TrimSpace(string(content))
	v, convErr := strconv.Atoi(text)
	if convErr != nil || v < 0 {
		return false, 0, "hung_task_timeout_secs 解析失败（" + text + "），hungtask 源停用"
	}
	if v == 0 {
		return false, 0, "内核 hung_task 检测已被禁用（kernel.hung_task_timeout_secs=0），hungtask 源停用"
	}
	return true, v, ""
}

// parseTgidStatus 从 /proc/<tid>/status 文本解析 Tgid 行（纯函数供单测；
// 被卡任务可能只是线程，stat 首字段是 tid 不是 tgid，必须读 status）。
func parseTgidStatus(content string) (uint32, bool) {
	for _, line := range strings.Split(content, "\n") {
		rest, ok := strings.CutPrefix(line, "Tgid:")
		if !ok {
			continue
		}
		v, err := strconv.Atoi(strings.TrimSpace(rest))
		if err == nil && v > 0 {
			return uint32(v), true
		}
	}
	return 0, false
}

// resolveTGID 读 /proc/<tid>/status 补全 tgid（任务已消失/非 Linux → false，
// 事件照常产出，enrichment=unresolved 如实标注）。
func resolveTGID(tid uint32) (uint32, bool) {
	b, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(tid), 10) + "/status")
	if err != nil {
		return 0, false
	}
	return parseTgidStatus(string(b))
}

// ---- 事件解码（纯逻辑，供单测） ----

// Event 是内核统一事件载荷的用户态形态。
type Event struct {
	TsNS uint64
	Type uint32 // 1=hung_task 2=softlockup
	Pid  uint32 // hung_task=被卡任务 tid；softlockup=当前任务 tgid
	Cpu  uint32
	Comm string
}

// eventSize 与 C 侧 struct kernel_anomaly_event 逐字节对应：
// ts(8) type(4) pid(4) cpu(4) pad(4) comm(16) = 40。
const eventSize = 40

// decodeEvent 从 ringbuf 原始样本解码（host 字节序、固定偏移）。
// 长度不符立即报错——C 结构漂移必须显式暴露，不允许静默错位。
func decodeEvent(raw []byte) (Event, error) {
	var out Event
	if len(raw) != eventSize {
		return out, fmt.Errorf("内核异常事件样本长度 %d ≠ %d（C 结构漂移？）", len(raw), eventSize)
	}
	bo := eventByteOrder()
	out.TsNS = bo.Uint64(raw[0:8])
	out.Type = bo.Uint32(raw[8:12])
	out.Pid = bo.Uint32(raw[12:16])
	out.Cpu = bo.Uint32(raw[16:20])
	out.Comm = commFromBytes(raw[24:40])
	return out, nil
}

// commFromBytes 从原始样本切出的 comm 字节段转字符串（NUL 截断）。
func commFromBytes(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// eventByteOrder 返回宿主字节序（与内核 ringbuf 内存一致）。
func eventByteOrder() binary.ByteOrder {
	switch runtime.GOARCH {
	case "amd64", "arm64", "arm", "386", "loong64", "mips64le", "mipsle", "ppc64le", "riscv64":
		return binary.LittleEndian
	default:
		return binary.BigEndian
	}
}
