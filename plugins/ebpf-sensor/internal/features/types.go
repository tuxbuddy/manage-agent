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
)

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

// DefaultRequirements 返回 #1 RFC 第一阶段（P0）四个探针的能力需求。
//
//   - sched_runqlat（#10）：经典 tracepoint + 手工 ctx 结构，无 BTF 依赖；
//     纯 map 聚合输出，不需要 ringbuf/perfbuf 事件通道；
//   - blockio_latency（#11）：tp_btf + struct request CO-RE，需要 BTF（内核 ≥5.5）；
//     慢 IO 事件走 ringbuf（缺失时回退 perfbuf）；
//   - tcp_retrans（#12）：tp_btf + struct sock CO-RE，需要 BTF（内核 ≥5.5）；
//     纯 map 聚合输出，不需要事件通道；
//   - oom_events（#13）：经典 tracepoint（mark_victim，pid 单字段）+ sched fork/exit；
//     无 BTF 硬依赖；OOM 与进程异常退出事件走 ringbuf（缺失时回退 perfbuf）。
func DefaultRequirements() []ProbeRequirement {
	tr := []Transport{TransportRingbuf, TransportPerfbuf}
	return []ProbeRequirement{
		{Name: "sched_runqlat", NeedsProg: CheckTracepoint},
		{Name: "blockio_latency", NeedsBTF: true, NeedsProg: CheckTracepoint, Transports: tr},
		{Name: "tcp_retrans", NeedsBTF: true, NeedsProg: CheckTracepoint},
		{Name: "oom_events", NeedsProg: CheckTracepoint, Transports: tr},
	}
}
