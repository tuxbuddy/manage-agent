// Package features 实现 eBPF Sensor 的内核能力探测与探针降级决策。
//
// 设计原则：
//   - 能力结论来自实际探测（bpf(2) 试创建 map / 试加载最小程序、检查 BTF 文件），
//     而非仅比较 uname -r 版本号；
//   - 任何一项不满足都输出结构化原因，绝不伪造可用性或静默当作正常；
//   - 单个探针不满足前提时仅跳过该探针（quality=unsupported），不影响其余探针与宿主心跳。
package features

import (
	"strings"
)

// 能力检查项名称。
const (
	CheckBPFSyscall = "bpf_syscall"
	CheckBTF        = "btf"
	CheckRingbuf    = "map_ringbuf"
	CheckPerfbuf    = "map_perfbuf"
	CheckTracepoint = "prog_tracepoint"
	CheckKprobe     = "prog_kprobe"
	CheckFentry     = "fentry"
	CheckTracefs    = "tracefs"
)

// SharedFeatureName 把本仓的检查项名映射到共享特性位表
// （tuxbuddy/system-monitor docs/probe-ownership.md，#20 对齐）。
// 显式映射的差异点：
//   - 共享表用 `btf_core`（BTF 可用且 CO-RE 可用），本仓历史名为 `btf`；
//   - 共享表用 `tracepoint` / `kprobe`，本仓历史名为 `prog_tracepoint` / `prog_kprobe`。
//
// 两侧结论必须一致，仅名称经此映射对齐；控制面按共享名下发策略时以此为准。
func SharedFeatureName(check string) string {
	switch check {
	case CheckBTF:
		return "btf_core"
	case CheckRingbuf:
		return "ringbuf"
	case CheckPerfbuf:
		return "perfbuf"
	case CheckTracepoint:
		return "tracepoint"
	case CheckKprobe:
		return "kprobe"
	default:
		// bpf_syscall / fentry / tracefs 与共享表同名同义，原样返回。
		return check
	}
}

// SharedFeatureChecks 返回与共享特性位表对齐的 {共享名, 本仓检查项} 列表，
// 供 -doctor 输出（保证两侧同一内核结论一致、命名可互认）。
func SharedFeatureChecks() [][2]string {
	return [][2]string{
		{"bpf_syscall", CheckBPFSyscall},
		{"btf_core", CheckBTF},
		{"tracepoint", CheckTracepoint},
		{"kprobe", CheckKprobe},
		{"ringbuf", CheckRingbuf},
		{"perfbuf", CheckPerfbuf},
		{"fentry", CheckFentry},
		{"tracefs", CheckTracefs},
	}
}

// FeatureBit 是 -doctor 输出的共享特性位（与 probe-ownership.md 命名一致）。
type FeatureBit struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	// Check 是本仓内部检查项名（与共享名的映射见 SharedFeatureName）。
	Check  string `json:"check"`
	Detail string `json:"detail,omitempty"`
}

// SharedFeatureBits 按共享特性位表顺序输出当前内核的能力位。
func SharedFeatureBits(rep Report) []FeatureBit {
	out := make([]FeatureBit, 0, 8)
	for _, pair := range SharedFeatureChecks() {
		shared, check := pair[0], pair[1]
		out = append(out, FeatureBit{
			Name:   shared,
			OK:     rep.Supports(check),
			Check:  check,
			Detail: rep.Reason(check),
		})
	}
	return out
}

// 事件传输通道。
type Transport string

const (
	TransportRingbuf Transport = "ringbuf"
	TransportPerfbuf Transport = "perfbuf"
)

// 探针决策的质量标记，与 Evidence Contract 对齐。
const (
	QualityValid       = "valid"
	QualityUnsupported = "unsupported"
)

// Check 表示一项内核/环境能力探测结果。
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Report 是一次完整能力探测的结果快照。
type Report struct {
	KernelRelease string  `json:"kernel_release"`
	Arch          string  `json:"arch"`
	BTFPath       string  `json:"btf_path,omitempty"`
	Checks        []Check `json:"checks"`
}

// Supports 返回指定能力检查项是否通过；未执行过的检查项视为不支持。
func (r Report) Supports(name string) bool {
	for _, c := range r.Checks {
		if c.Name == name {
			return c.OK
		}
	}
	return false
}

// Reason 返回指定检查项的说明；不存在时返回明确原因。
func (r Report) Reason(name string) string {
	for _, c := range r.Checks {
		if c.Name == name {
			return c.Detail
		}
	}
	return "capability check not executed: " + name
}

// UnsupportedReasons 汇总所有未满足项的说明。
func (r Report) UnsupportedReasons() []string {
	var out []string
	for _, c := range r.Checks {
		if !c.OK {
			out = append(out, c.Name+": "+c.Detail)
		}
	}
	return out
}

// PerfEventExemptNote 是 perf_event 直挂探针在 doctor 决策里的诚实标注：
// 该探针不经 bpf() 能力位门控（不加载 BPF 程序），恒判可用。
const PerfEventExemptNote = "perf_event(bpf-gate-exempt)"

// ProbeRequirement 描述一个探针运行所需的内核能力。
type ProbeRequirement struct {
	// Name 探针唯一标识，如 sched_runqlat。
	Name string
	// NeedsBTF 是否依赖内核 BTF 进行 CO-RE 重定位。
	NeedsBTF bool
	// NeedsProg 所需程序类型检查项（CheckTracepoint 或 CheckKprobe）。
	NeedsProg string
	// Transports 可接受的事件传输通道，按优先级排列（前者不可用时回退到后者）。
	Transports []Transport
	// PerfEventOnly 表示探针走 perf_event_open 直挂（不加载 BPF 程序，
	// 不依赖 bpf() 能力位，如 profile_oncpu）。此类探针在 doctor 决策里
	// 恒 Enabled=true 并以 PerfEventExemptNote 标注豁免口径——否则 runner
	// 真跑了该探针而 doctor 清单缺席，CI 矩阵会误报「命名口径漂移」NOTE。
	PerfEventOnly bool
}

// ProbeDecision 是某个探针在当前内核上的调度决策。
type ProbeDecision struct {
	Probe     string    `json:"probe"`
	Enabled   bool      `json:"enabled"`
	Quality   string    `json:"quality"`
	Transport Transport `json:"transport,omitempty"`
	Reason    string    `json:"reason,omitempty"`
}

func transportCheckName(t Transport) string {
	switch t {
	case TransportRingbuf:
		return CheckRingbuf
	case TransportPerfbuf:
		return CheckPerfbuf
	default:
		return "map_" + string(t)
	}
}

// Plan 根据探测报告为每个探针选择可用的事件通道。
// 缺少硬性前提（如 bpf() 被禁用、需要 BTF 但缺失、程序类型不可加载）或所有传输通道
// 均不可用时，决策为 Enabled=false / Quality=unsupported，并写明全部缺失原因。
func Plan(reqs []ProbeRequirement, rep Report) []ProbeDecision {
	out := make([]ProbeDecision, 0, len(reqs))
	for _, req := range reqs {
		if req.PerfEventOnly {
			// perf_event 直挂探针：bpf() 位不适用（纯 perf_event_open 采样），
			// 恒判可用并如实标注豁免口径，保持 doctor 清单与 runner 事件同集。
			out = append(out, ProbeDecision{
				Probe:   req.Name,
				Enabled: true,
				Quality: QualityValid,
				Reason:  PerfEventExemptNote,
			})
			continue
		}
		var reasons []string
		if !rep.Supports(CheckBPFSyscall) {
			reasons = append(reasons, CheckBPFSyscall+": "+rep.Reason(CheckBPFSyscall))
		}
		if req.NeedsBTF && !rep.Supports(CheckBTF) {
			reasons = append(reasons, CheckBTF+": "+rep.Reason(CheckBTF))
		}
		if req.NeedsProg != "" && !rep.Supports(req.NeedsProg) {
			reasons = append(reasons, req.NeedsProg+": "+rep.Reason(req.NeedsProg))
		}
		var chosen Transport
		for _, tr := range req.Transports {
			if rep.Supports(transportCheckName(tr)) {
				chosen = tr
				break
			}
		}
		if len(req.Transports) > 0 && chosen == "" {
			var trReasons []string
			for _, tr := range req.Transports {
				name := transportCheckName(tr)
				trReasons = append(trReasons, name+": "+rep.Reason(name))
			}
			reasons = append(reasons, "no usable event transport ("+strings.Join(trReasons, "; ")+")")
		}
		if len(reasons) > 0 {
			out = append(out, ProbeDecision{
				Probe:   req.Name,
				Enabled: false,
				Quality: QualityUnsupported,
				Reason:  strings.Join(reasons, "; "),
			})
			continue
		}
		out = append(out, ProbeDecision{
			Probe:     req.Name,
			Enabled:   true,
			Quality:   QualityValid,
			Transport: chosen,
		})
	}
	return out
}

// DefaultRequirements 返回 P0 四探针（#10–#13）与 P1 探针的能力需求。
//
//   - sched_runqlat（#10）：经典 tracepoint + 手工 ctx 结构，无 BTF 依赖；
//     纯 map 聚合输出，不需要事件通道；
//   - blockio_latency（#11）：经典 tracepoint（4.19–6.6 entry 布局一致），
//     无 BTF 依赖；慢 IO 事件走 ringbuf（<5.8 内核降级 unsupported）；
//   - tcp_retrans（#12）：tp_btf + struct sock CO-RE，需要 BTF（内核 ≥5.5）；
//     纯 map 聚合输出，不需要事件通道；
//   - oom_events（#13）：经典 tracepoint（mark_victim，pid 单字段）+ sched fork/exit；
//     无 BTF 硬依赖；OOM 与进程异常退出事件走 ringbuf（<5.8 内核降级 unsupported）；
//   - reclaim_skbdrop（#22）：vmscan/skb 经典 tracepoint，无 BTF 硬依赖
//     （BTF 仅用于 kfree_skb 设备维度增强，缺失自动降级）；纯 map 聚合输出；
//   - vfs_pagefault（#21）：syscalls 组 tracepoint（read/write/fsync 必备，
//     openat/openat2/fdatasync/page_fault_user 可选降级），无 BTF 依赖；
//     纯 map 聚合输出；
//   - irq_wakeup（#23）：irq/sched 经典 tracepoint（migrate_task 可选降级），
//     无 BTF 依赖；纯 map 聚合输出；
//   - offcpu（#16）：sched_switch 经典 tracepoint，无 BTF 依赖；纯 map 聚合
//     输出；
//   - profile_oncpu（#16）：perf_event_open 直挂采样（PERF_TYPE_SOFTWARE
//     CPU_CLOCK，不加载 BPF 程序），不依赖 bpf() 能力位——以 PerfEventOnly
//     单独列入，doctor 标注 PerfEventExemptNote，保持 doctor 清单与 runner
//     事件同集（否则 CI 矩阵误报「事件存在但 doctor 未列出」NOTE）。
//   - fs_ext4（#44）：ext4:ext4_error 经典 tracepoint（4.19–6.12 entry
//     布局逐字段核对一致），无 BTF 依赖；错误明细走 ringbuf（<5.8 内核
//     降级 unsupported），窗口汇总与 /sys/fs/ext4 交叉验证为 map 聚合。
//   - kernel_anomaly（#73）：hungtask 源 = sched:sched_process_hang 经典
//     tracepoint（无 BTF 依赖，挂载前按 hung_task_timeout_secs 判定检测器
//     是否启用）；softlockup 源 = fentry/add_taint（需 ≥5.5 + BTF，缺失
//     只降级该子路径，不阻断探针）；事件驱动零常态开销，事件走 ringbuf
//     （<5.8 内核降级 unsupported）；两源皆失时 Start 结构化失败。
func DefaultRequirements() []ProbeRequirement {
	rb := []Transport{TransportRingbuf}
	return []ProbeRequirement{
		{Name: "sched_runqlat", NeedsProg: CheckTracepoint},
		{Name: "blockio_latency", NeedsProg: CheckTracepoint, Transports: rb},
		{Name: "tcp_retrans", NeedsBTF: true, NeedsProg: CheckTracepoint},
		{Name: "oom_events", NeedsProg: CheckTracepoint, Transports: rb},
		{Name: "reclaim_skbdrop", NeedsProg: CheckTracepoint},
		{Name: "vfs_pagefault", NeedsProg: CheckTracepoint},
		{Name: "irq_wakeup", NeedsProg: CheckTracepoint},
		{Name: "offcpu", NeedsProg: CheckTracepoint},
		{Name: "profile_oncpu", PerfEventOnly: true},
		{Name: "fs_ext4", NeedsProg: CheckTracepoint, Transports: rb},
		{Name: "kernel_anomaly", NeedsProg: CheckTracepoint, Transports: rb},
	}
}
