package probes

// enrich.go —— 容器/K8s 元数据富化的探针侧公共接缝（manage-agent#61）。
//
// internal/cri 的 Resolver 按 pid 解析 container_id / namespace / pod_name /
// pod_uid（未解析返回 nil，绝不猜测）。各探针不必直接依赖 cri 包实现细节：
// 只依赖下面这个最小接口，测试注入 fixture 富化器即可断言标签落地。
//
// 富化纪律（与 internal/cri 同一套原则）：
//   - 只在**已有 pid 维度**的输出上合并标签（Top-K、逐事件 pid 字段）；
//   - 富化器缺席（nil，或无 CRI socket 的禁用态 Resolver）→ 一个键都不合入，
//     事件照常产出（降级不崩）；
//   - 未解析 → 返回 nil → 同样不合入（宁缺毋滥，绝不把宿主进程猜成容器）。

// ContainerEnricher 是容器元数据富化的最小接口：按 pid 返回容器标签，
// 未解析返回 nil。*cri.Resolver 满足它；测试可用任意假件。
type ContainerEnricher interface {
	Labels(pid uint32) map[string]any
}

// MergeContainerLabels 把富化器解析出的容器标签合入 dst（就地）。
// e 为 nil、或该 pid 未解析时不做任何修改——事件产出不受影响。
func MergeContainerLabels(dst map[string]any, e ContainerEnricher, pid uint32) {
	if dst == nil || e == nil {
		return
	}
	cl := e.Labels(pid)
	if cl == nil {
		return
	}
	for k, v := range cl {
		dst[k] = v
	}
}
