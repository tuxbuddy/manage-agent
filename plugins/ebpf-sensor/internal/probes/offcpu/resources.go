package offcpu

import (
	"github.com/cilium/ebpf"
)

// WalkResources 实现开销自观测的资源遍历（manage-agent#83）。
// offcpu 的有栈/无栈两种变体共用 coreMaps 句柄（#65），这里按各句柄的
// 实际非 nil 状态逐个上报，map 名与 BPF C 对象名一致。
func (p *Probe) WalkResources(visit func(kind, name string, prog *ebpf.Program, m *ebpf.Map)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.prog != nil {
		visit("program", offcpuProgTpSwitch, p.prog, nil)
	}
	for _, item := range []struct {
		name string
		m    *ebpf.Map
	}{
		{offcpuMapOffcpuHist, p.core.hist},
		{offcpuMapOffcpuCounters, p.core.counters},
		{offcpuMapOffcpuProc, p.core.proc},
		{offcpuMapOffcpuStart, p.core.start},
		{offcpuMapOffcpuConfig, p.core.config},
		{offcpuMapOffcpuStacks, p.core.stacks},
		{offcpuMapOffcpuAgg, p.core.agg},
	} {
		if item.m != nil {
			visit("map", item.name, nil, item.m)
		}
	}
}
