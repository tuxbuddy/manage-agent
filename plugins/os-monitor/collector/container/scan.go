package container

import (
	"github.com/tuxbuddy/manage-agent/plugins/sdk/containerattr"
)

// 默认上限（配置可覆盖；与 collector/cgroup 节流扫描同口径）。
// 扫描实现已抽取到 plugins/sdk/containerattr（#82 D1-A），常量保持
// 包内名字不变以兼容既有调用方与测试。
const (
	DefaultMaxGroups = containerattr.DefaultMaxGroups // 单轮扫描的 cgroup 目录上限（全部根共享预算）
	DefaultMaxDepth  = containerattr.DefaultMaxDepth  // 扫描深度上限（kubepods 路径 ≤ 4 层）
	DefaultTopK      = 16                             // 每族发射的容器 Top-K 上限
	DefaultMaxIfaces = 4                              // 每容器网络接口上限
)

// entry 是一个容器 cgroup 在本轮扫描中的合并视图（同一相对路径可能在
// v1 的 cpu/memory 两棵树各出现一次，按 rel 合并）。
type entry struct {
	rel     string
	attr    Attribution
	cpu     *cpuSample // 来自 cpu/unified 根（缺文件时为 nil）
	mem     *memSample // 来自 memory/unified 根（缺文件时为 nil）
	procDir string     // 供 netns 取 cgroup.procs 的目录（cpu/unified 优先）
}

// scanResult 是一轮扫描结论。
type scanResult struct {
	entries   []*entry // 仅含归属成功的容器（非容器 cgroup 不入列）
	truncated bool     // 触达 MaxGroups 上限
}

// scan 有界扫描 cgroup 树：归属解析/合并/排序复用 sdk/containerattr.Scan
// （#82 D1-A），本包在此之上按根类型读取 CPU/内存样本（行为与 #69 一致）。
func (t *MetricsTask) scan() scanResult {
	discovered, truncated := containerattr.Scan(t.opts.BaseDir, t.opts.MaxGroups, t.opts.MaxDepth)
	res := scanResult{truncated: truncated}
	for _, e := range discovered {
		out := &entry{rel: e.Rel, attr: e.Attr, procDir: e.ProcDir}
		if dir := e.Dir(containerattr.KindUnified); dir != "" {
			out.cpu = readCPUSample(dir)
			out.mem = readMemSample(dir)
		}
		if dir := e.Dir(containerattr.KindCPU); dir != "" {
			out.cpu = readCPUSample(dir)
		}
		if dir := e.Dir(containerattr.KindMemory); dir != "" {
			out.mem = readMemSample(dir)
		}
		res.entries = append(res.entries, out)
	}
	return res
}
