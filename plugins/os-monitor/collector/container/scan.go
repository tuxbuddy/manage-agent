package container

import (
	"os"
	"path/filepath"
)

// 默认上限（配置可覆盖；与 collector/cgroup 节流扫描同口径）。
const (
	DefaultMaxGroups = 512 // 单轮扫描的 cgroup 目录上限（全部根共享预算）
	DefaultMaxDepth  = 8   // 扫描深度上限（kubepods 路径 ≤ 4 层）
	DefaultTopK      = 16  // 每族发射的容器 Top-K 上限
	DefaultMaxIfaces = 4   // 每容器网络接口上限
)

// root 是一个可枚举的 cgroup 挂载根。
// kind 决定该根能提供哪类样本：
//   - "unified"：v2 统一层（cpu + memory 同树）；
//   - "cpu"：v1 的 cpu,cpuacct / cpu 挂载（cpu 样本 + cgroup.procs）；
//   - "memory"：v1 的 memory 挂载（内存样本）。
type root struct {
	version string // "v1" / "v2"
	kind    string
	path    string
}

// detectRoots 发现本机的 cgroup 挂载根（与 collector/cgroup 同口径的
// v1/v2 双发现；v1 下 cpu 根先于 memory 根，保证 netns 的 cgroup.procs
// 优先取 cpu 树）。
func detectRoots(base string) []root {
	if _, err := os.Stat(filepath.Join(base, "cgroup.controllers")); err == nil {
		return []root{{version: "v2", kind: "unified", path: base}}
	}
	var out []root
	for _, name := range []string{"cpu,cpuacct", "cpu"} {
		if fi, err := os.Stat(filepath.Join(base, name)); err == nil && fi.IsDir() {
			out = append(out, root{version: "v1", kind: "cpu", path: filepath.Join(base, name)})
			break
		}
	}
	if fi, err := os.Stat(filepath.Join(base, "memory")); err == nil && fi.IsDir() {
		out = append(out, root{version: "v1", kind: "memory", path: filepath.Join(base, "memory")})
	}
	return out
}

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

// scan 有界扫描 cgroup 树：逐层 BFS、共享 MaxGroups 目录预算，只把能
// 解析出容器归属的目录收进 entries（按 rel 稳定排序，供测试断言）。
func (t *MetricsTask) scan() scanResult {
	roots := detectRoots(t.opts.BaseDir)
	var res scanResult
	if len(roots) == 0 {
		return res
	}
	byRel := map[string]*entry{}
	visited := 0

	for _, r := range roots {
		type node struct {
			abs   string
			depth int
		}
		queue := []node{{abs: r.path, depth: 0}}
		for len(queue) > 0 {
			if visited >= t.opts.MaxGroups {
				res.truncated = true
				break
			}
			n := queue[0]
			queue = queue[1:]
			visited++

			rel, err := filepath.Rel(r.path, n.abs)
			if err != nil || rel == "." {
				rel = ""
			}
			rel = filepath.ToSlash(rel)
			if rel != "" {
				if attr, ok := ParseAttribution(rel); ok {
					e := byRel[rel]
					if e == nil {
						e = &entry{rel: rel, attr: attr}
						byRel[rel] = e
					}
					switch r.kind {
					case "unified": // v2：cpu 与 memory 同树
						e.cpu = readCPUSample(n.abs)
						e.mem = readMemSample(n.abs)
						if e.procDir == "" {
							e.procDir = n.abs
						}
					case "cpu": // v1：cpu 树（兼作 procs 来源）
						e.cpu = readCPUSample(n.abs)
						if e.procDir == "" {
							e.procDir = n.abs
						}
					case "memory": // v1：memory 树
						e.mem = readMemSample(n.abs)
						if e.procDir == "" {
							e.procDir = n.abs
						}
					}
				}
			}
			if n.depth >= t.opts.MaxDepth {
				continue
			}
			entries, err := os.ReadDir(n.abs)
			if err != nil {
				continue
			}
			for _, de := range entries {
				if de.IsDir() {
					queue = append(queue, node{
						abs:   filepath.Join(n.abs, de.Name()),
						depth: n.depth + 1,
					})
				}
			}
		}
		if res.truncated {
			break
		}
	}

	res.entries = make([]*entry, 0, len(byRel))
	for _, e := range byRel {
		res.entries = append(res.entries, e)
	}
	// 按 rel 排序：输出与截断顺序稳定（同值排序、测试断言友好）。
	sortEntries(res.entries)
	return res
}

// sortEntries 按 rel 升序（插入排序，规模受 MaxGroups 约束）。
func sortEntries(list []*entry) {
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].rel < list[j-1].rel; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
}
