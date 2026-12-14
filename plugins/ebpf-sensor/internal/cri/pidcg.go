package cri

// pidcg.go —— BPF 侧「事件 pid → cgroup id」记录器（manage-agent#63）。
//
// 为什么需要它：eBPF 事件里的 pid 是初始 pid namespace 的编号，而 sensor
// 可能运行在私有 pid namespace 内（kind 节点容器经 docker exec 启动、无
// hostPID 的 DaemonSet），/proc/<该pid> 不存在 → 富化链在「pid → cgroup」
// 这一步整体断掉（判据 1/2 的 container_id 零命中）。本文件把 sched_switch
// 上的记录程序加载挂载起来，供 Resolver 以命名空间无关的 cgroup id 查询；
// cgroup id → 路径的还原在 cgroupindex.go。
//
// 加载/挂载任一步失败由调用方降级为直接读 /proc 的旧行为（宿主拓扑依旧
// 正确），不视为致命错误。

import (
	"fmt"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

//go:generate env BPF_CFLAGS_EXTRA=-I../probes bash ../../bpf-generate.sh pidcg bpf/pidcg_kern.c

// PIDRecorder 是 BPF 侧 pid → cgroup id 记录器（满足 PIDSource）。
type PIDRecorder struct {
	coll *ebpf.Collection
	lnk  link.Link
	m    *ebpf.Map

	closeOnce sync.Once
}

// openPIDRecorder 加载并挂载 sched:sched_switch 记录程序。
func openPIDRecorder() (*PIDRecorder, error) {
	spec, err := loadPidcg()
	if err != nil {
		return nil, fmt.Errorf("pidcg spec: %w", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("pidcg load: %w", err)
	}
	prog, ok := coll.Programs["pidcg_record"]
	if !ok {
		coll.Close()
		return nil, fmt.Errorf("pidcg: program pidcg_record missing")
	}
	m, ok := coll.Maps["pidcg"]
	if !ok {
		coll.Close()
		return nil, fmt.Errorf("pidcg: map pidcg missing")
	}
	lnk, err := link.Tracepoint("sched", "sched_switch", prog, nil)
	if err != nil {
		coll.Close()
		return nil, fmt.Errorf("pidcg attach sched:sched_switch: %w", err)
	}
	return &PIDRecorder{coll: coll, lnk: lnk, m: m}, nil
}

// CgroupID 实现 PIDSource：查该 pid（初始 namespace 编号）最近一次切出时
// 记录的 cgroup id。未记录返回 ok=false。
func (p *PIDRecorder) CgroupID(pid uint32) (uint64, bool) {
	if p == nil || p.m == nil {
		return 0, false
	}
	var v uint64
	if err := p.m.Lookup(&pid, &v); err != nil || v == 0 {
		return 0, false
	}
	return v, true
}

// Close 卸载挂载并释放 BPF 资源（幂等）。
func (p *PIDRecorder) Close() error {
	if p == nil {
		return nil
	}
	var err error
	p.closeOnce.Do(func() {
		if p.lnk != nil {
			err = p.lnk.Close()
		}
		if p.coll != nil {
			p.coll.Close()
		}
	})
	return err
}
