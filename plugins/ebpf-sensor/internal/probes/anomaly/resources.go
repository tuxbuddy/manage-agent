package anomaly

import (
	"github.com/cilium/ebpf"

	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
)

// WalkResources 实现开销自观测的资源遍历（manage-agent#83）：持锁快照当前
// 已加载的 BPF 程序与 map 句柄，交给 visit 逐项查询只读元数据。
func (p *Probe) WalkResources(visit func(kind, name string, prog *ebpf.Program, m *ebpf.Map)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.objs != nil {
		probes.WalkObjects(p.objs, visit)
	}
}
