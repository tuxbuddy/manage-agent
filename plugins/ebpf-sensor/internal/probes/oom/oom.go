// Package oom 实现 OOM Kill 与进程生命周期事件探针（manage-agent#13）。
//
// 挂载：
//   - oom/mark_victim（经典 tracepoint，4.19+ 稳定，无 BTF 依赖）：
//     OOM 被杀进程 pid + 触发者 pid/comm/cgroup_id，逐条上报（memory.oom
//     契约事件，value=1，与黄金向量 memory_oom_ok 同构）；
//   - tp_btf/sched_process_exit（BTF，≥5.5）：异常退出（信号终止或非零退出码）
//     逐条上报（传感器本地记录 proc.exit），正常退出仅计数；
//     挂载失败自动降级为经典 sched_process_exit（仅计数，缺退出码，如实标注）；
//   - sched/sched_process_fork（经典）：fork 仅聚合计数（高频降噪）。
//
// 用户态元数据补全：mark_victim entry 只有 pid，victim 的 tgid/comm 在事件
// 到达时经 /proc/<pid> 短 TTL 缓存补全（enrichment=procfs 标记；PID 已消失时
// 如实标注 enrichment=unresolved）。
//
// 降级路径：无 BPF syscall/tracepoint → unsupported；BTF 缺失 → 禁用
// tp_btf 退出路径并降级为仅计数；ringbuf 缺失（<5.8）→ unsupported。
// Close 卸载全部 link/program/map。
package oom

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

//go:generate bash ../../../bpf-generate.sh oom bpf/oom_kern.c

// Name 是探针标识（与 features.DefaultRequirements 一致）。
const Name = "oom_events"

// Kind 是 OOM 事件的共享契约 kind（count 单位）。
const Kind = "memory.oom"

const (
	defaultInterval = 15 * time.Second
	enrichTTL       = 30 * time.Second
	enrichCacheMax  = 4096
)

// Probe 是 OOM 与进程生命周期事件探针。
type Probe struct {
	em       probes.Emitter
	interval time.Duration
	agentID  string
	rep      features.Report
	cri      probes.ContainerEnricher // 可选容器富化（#61，nil = 未启用）

	mu         sync.Mutex
	objs       *oomObjects
	links      []link.Link
	ringReader *ringbuf.Reader
	btfExits   bool // tp_btf 退出路径是否可用（false = 降级为仅计数）
	closed     bool

	enrichMu    sync.Mutex
	enrichCache map[uint32]enrichEntry
}

// SetContainerEnricher 注入 CRI 容器元数据富化器（#61；Start 前调用）。
func (p *Probe) SetContainerEnricher(e probes.ContainerEnricher) { p.cri = e }

// enrichEntry 是 pid → {comm, tgid} 的短 TTL 缓存条目。
type enrichEntry struct {
	Comm  string
	TGID  uint32
	At    time.Time
	Found bool
}

// New 构造探针。
func New(em probes.Emitter, interval time.Duration, agentID string) *Probe {
	if interval <= 0 {
		interval = defaultInterval
	}
	return &Probe{
		em:          em,
		interval:    interval,
		agentID:     agentID,
		enrichCache: map[uint32]enrichEntry{},
	}
}

// Name 实现 probes.Probe。
func (p *Probe) Name() string { return Name }

// SpecForBudget 实现 probes.BudgetSpecProvider（#14 map 内存预算核算）。
func (p *Probe) SpecForBudget() (*ebpf.CollectionSpec, error) { return loadOom() }

// Check 实现 probes.Probe：需要 bpf(2)、tracepoint 与 ringbuf；
// BTF 只影响退出码路径（缺失时降级为仅计数，不阻断探针）。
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

// Start 实现 probes.Probe：加载对象、挂载 tracepoint、启动事件排空与采集循环。
func (p *Probe) Start(ctx context.Context) error {
	objs := &oomObjects{}
	if err := loadOomObjects(objs, nil); err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}

	// 必备：OOM 与 fork（经典 tracepoint）。
	for _, tp := range []struct {
		group, name string
		prog        *ebpf.Program
	}{
		{"oom", "mark_victim", objs.TpMarkVictim},
		{"sched", "sched_process_fork", objs.TpFork},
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

	// 进程退出：优先 tp_btf（带退出码）；失败降级为经典（仅计数）。
	if l, err := link.AttachTracing(link.TracingOptions{
		AttachType: ebpf.AttachTraceRawTp,
		Program:    objs.TpExitBtf,
	}); err == nil {
		p.mu.Lock()
		p.links = append(p.links, l)
		p.btfExits = true
		p.mu.Unlock()
	} else {
		l, err := link.Tracepoint("sched", "sched_process_exit", objs.TpExitClassic, nil)
		if err != nil {
			_ = objs.Close()
			return fmt.Errorf("attach sched:sched_process_exit: %w", err)
		}
		p.mu.Lock()
		p.links = append(p.links, l)
		p.mu.Unlock()
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe":  Name,
			"phase":  "degraded",
			"reason": fmt.Sprintf("tp_btf/sched_process_exit unavailable (%v)；降级为仅计数，无退出码", err),
		})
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

// Close 实现 probes.Probe：卸载全部 link/program/map（幂等）。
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
		return fmt.Errorf("close oom probe: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (p *Probe) closeAll() {
	_ = p.Close()
}

// drainEvents 排空 OOM / 异常退出事件流。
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

// handleEvent 解码并发射单条内核事件。
func (p *Probe) handleEvent(raw []byte) {
	evt, err := decodeProbeEvent(raw)
	if err != nil {
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe": Name, "phase": "event-decode-error", "reason": err.Error(),
		})
		return
	}
	now := bpfevent.NowRFC3339UTC()
	switch evt.Type {
	case 1: // OOM kill
		comm := evt.Comm
		tgid := evt.Tgid
		enrichment := "kernel"
		if comm == "" || tgid == 0 {
			// mark_victim 只有 pid：经 /proc 短 TTL 缓存补全。
			if en := p.enrich(evt.Pid); en != nil {
				if comm == "" {
					comm = en.Comm
				}
				if tgid == 0 {
					tgid = en.TGID
				}
				enrichment = "procfs"
			} else {
				enrichment = "unresolved"
			}
		}
		labels := map[string]any{
			"pid":          evt.Pid,
			"tgid":         tgid,
			"comm":         comm,
			"trigger_pid":  evt.TrigPid,
			"trigger_comm": evt.TrigComm,
			"cgroup_id":    evt.CgroupID,
			"enrichment":   enrichment,
			"scope":        "unknown", // 全局/memcg 区分待 memcg API 接入（见 #13 后续）
			"quality":      features.QualityValid,
			"agent_id":     p.agentID,
		}
		// #61：被杀进程的容器标签并入事件标签（宿主进程/未解析 → 不合入）。
		probes.MergeContainerLabels(labels, p.cri, evt.Pid)
		if err := p.em.EmitEvent(Kind, 1, bpfevent.EventOptions{Labels: labels}); err != nil {
			_ = p.em.EmitSensorRecord("probe.status", map[string]any{
				"probe": Name, "phase": "emit-error", "reason": err.Error(),
			})
		}
	case 2: // 异常退出（传感器本地记录；契约 kind 表无进程生命周期事件）
		fields := map[string]any{
			"probe":       Name,
			"pid":         evt.Pid,
			"tgid":        evt.Tgid,
			"comm":        evt.Comm,
			"exit_code":   evt.ExitCode,
			"exit_status": evt.ExitCode >> 8,
			"signal":      evt.Signal,
			"core":        evt.Core,
			"observed_at": now,
			"quality":     features.QualityValid,
			"agent_id":    p.agentID,
		}
		// #61：退出进程的容器标签并入记录（同上，未解析不合入）。
		probes.MergeContainerLabels(fields, p.cri, evt.Pid)
		_ = p.em.EmitSensorRecord("proc.exit", fields)
	}
}

// run 是采集主循环（只处理计数器；事件流独立排空）。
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
			var cnt []oomOomCounters
			if err := objs.OomCounters.Lookup(uint32(0), &cnt); err != nil {
				_ = p.em.EmitSensorRecord("probe.status", map[string]any{
					"probe": Name, "phase": "collect-error", "reason": err.Error(),
				})
				continue
			}
			var agg oomOomCounters
			for _, c := range cnt {
				agg.OomEvents += c.OomEvents
				agg.Forks += c.Forks
				agg.Exits += c.Exits
				agg.ExitsAbnormal += c.ExitsAbnormal
				agg.EventDropped += c.EventDropped
			}
			zero := make([]oomOomCounters, len(cnt))
			if err := objs.OomCounters.Put(uint32(0), zero); err != nil {
				_ = p.em.EmitSensorRecord("probe.status", map[string]any{
					"probe": Name, "phase": "collect-error", "reason": err.Error(),
				})
				continue
			}
			p.mu.Lock()
			degraded := !p.btfExits
			p.mu.Unlock()
			_ = p.em.EmitSensorRecord("proc.stats", map[string]any{
				"probe":          Name,
				"oom_events":     agg.OomEvents,
				"forks":          agg.Forks,
				"exits":          agg.Exits,
				"exits_abnormal": agg.ExitsAbnormal,
				"event_dropped":  agg.EventDropped,
				"exit_code_path": map[bool]string{true: "tp_btf", false: "degraded-count-only"}[degraded],
				"window_s":       p.interval.Seconds(),
			})
		}
	}
}

// enrich 经 /proc 补全 pid 的 comm/tgid（短 TTL 缓存，有界）。
func (p *Probe) enrich(pid uint32) *enrichEntry {
	p.enrichMu.Lock()
	e, ok := p.enrichCache[pid]
	if ok && time.Since(e.At) < enrichTTL {
		p.enrichMu.Unlock()
		if !e.Found {
			return nil
		}
		return &e
	}
	p.enrichMu.Unlock()

	comm, tgid := readProcIdentity(pid)
	found := comm != "" || tgid != 0
	p.enrichMu.Lock()
	if len(p.enrichCache) >= enrichCacheMax {
		p.enrichCache = map[uint32]enrichEntry{} // 有界：满即整体重置（避免扫淘汰开销）
	}
	p.enrichCache[pid] = enrichEntry{Comm: comm, TGID: tgid, At: time.Now(), Found: found}
	p.enrichMu.Unlock()
	if !found {
		return nil
	}
	return &enrichEntry{Comm: comm, TGID: tgid}
}

// readProcIdentity 在 Linux 上读取 /proc/<pid>/comm 与 stat 的 tgid；
// 其他平台或 PID 已消失时返回空值（enrichment=unresolved）。
func readProcIdentity(pid uint32) (string, uint32) {
	base := "/proc/" + strconv.FormatUint(uint64(pid), 10)
	comm, _ := os.ReadFile(base + "/comm")
	commStr := strings.TrimSpace(string(comm))
	var tgid uint32
	if stat, err := os.ReadFile(base + "/stat"); err == nil {
		// stat 首字段即 tgid。
		if i := strings.IndexByte(string(stat), ' '); i > 0 {
			if v, err := strconv.ParseUint(string(stat)[:i], 10, 32); err == nil {
				tgid = uint32(v)
			}
		}
	}
	return commStr, tgid
}

// ---- 事件解码（纯逻辑，供单测） ----

// ProbeEvent 是内核统一事件载荷的用户态形态。
type ProbeEvent struct {
	TsNS     uint64
	Type     uint32 // 1=OOM，2=异常退出
	Pid      uint32
	Tgid     uint32
	TrigPid  uint32
	ExitCode uint32
	Signal   uint8
	Core     uint8
	Abnormal uint8
	Comm     string
	TrigComm string
	CgroupID uint64
}

// probeEventSize 与 C 侧 struct oom_probe_event 逐字节对应：
// ts(8) type(4) pid(4) tgid(4) trig_pid(4) exit_code(4) signal(1) core(1)
// abnormal(1) pad(1) comm(16) trig_comm(16) cgroup_id(8) = 72。
const probeEventSize = 72

// decodeProbeEvent 从 ringbuf 原始样本解码（host 字节序、固定偏移）。
func decodeProbeEvent(raw []byte) (ProbeEvent, error) {
	var out ProbeEvent
	if len(raw) != probeEventSize {
		return out, fmt.Errorf("oom 事件样本长度 %d ≠ %d（C 结构漂移？）", len(raw), probeEventSize)
	}
	bo := probeByteOrder()
	out.TsNS = bo.Uint64(raw[0:8])
	out.Type = bo.Uint32(raw[8:12])
	out.Pid = bo.Uint32(raw[12:16])
	out.Tgid = bo.Uint32(raw[16:20])
	out.TrigPid = bo.Uint32(raw[20:24])
	out.ExitCode = bo.Uint32(raw[24:28])
	out.Signal = raw[28]
	out.Core = raw[29]
	out.Abnormal = raw[30]
	out.Comm = commFromBytes(raw[32:48])
	out.TrigComm = commFromBytes(raw[48:64])
	out.CgroupID = bo.Uint64(raw[64:72])
	return out, nil
}

func commFromBytes(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// probeByteOrder 返回宿主字节序（与内核 per-CPU/ringbuf 内存一致）。
func probeByteOrder() binary.ByteOrder {
	switch runtime.GOARCH {
	case "amd64", "arm64", "arm", "386", "loong64", "mips64le", "mipsle", "ppc64le", "riscv64":
		return binary.LittleEndian
	default:
		return binary.BigEndian
	}
}
