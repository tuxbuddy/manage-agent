package containerattr

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// 默认上限（配置可覆盖；与 os-monitor collector/cgroup 节流扫描同口径）。
const (
	DefaultMaxGroups    = 512 // 单轮扫描的 cgroup 目录上限（全部根共享预算）
	DefaultMaxDepth     = 8   // 扫描深度上限（kubepods 路径 ≤ 4 层）
	DefaultMaxProcDepth = 3   // cgroup.procs 缺失时向下找进程的层数上限
)

// 根类型（Root.Kind / Entry.Dirs 的键）。
const (
	KindUnified = "unified" // v2 统一层（cpu + memory 同树）
	KindCPU     = "cpu"     // v1 cpu,cpuacct / cpu 挂载
	KindMemory  = "memory"  // v1 memory 挂载
)

// Root 是一个可枚举的 cgroup 挂载根。
// Kind 决定该根能提供哪类样本：
//   - KindUnified：v2 统一层（cpu + memory 同树）；
//   - KindCPU：v1 的 cpu,cpuacct / cpu 挂载（cpu 样本 + cgroup.procs）；
//   - KindMemory：v1 的 memory 挂载（内存样本）。
type Root struct {
	Version string // "v1" / "v2"
	Kind    string
	Path    string
}

// DetectRoots 发现本机的 cgroup 挂载根（与 collector/cgroup 同口径的
// v1/v2 双发现；v1 下 cpu 根先于 memory 根，保证 netns 的 cgroup.procs
// 优先取 cpu 树）。
func DetectRoots(base string) []Root {
	if _, err := os.Stat(filepath.Join(base, "cgroup.controllers")); err == nil {
		return []Root{{Version: "v2", Kind: KindUnified, Path: base}}
	}
	var out []Root
	for _, name := range []string{"cpu,cpuacct", "cpu"} {
		if fi, err := os.Stat(filepath.Join(base, name)); err == nil && fi.IsDir() {
			out = append(out, Root{Version: "v1", Kind: KindCPU, Path: filepath.Join(base, name)})
			break
		}
	}
	if fi, err := os.Stat(filepath.Join(base, "memory")); err == nil && fi.IsDir() {
		out = append(out, Root{Version: "v1", Kind: KindMemory, Path: filepath.Join(base, "memory")})
	}
	return out
}

// Entry 是一轮扫描中的容器 cgroup 视图（v1 的 cpu/memory 两棵树按 rel
// 合并到同一条目；同一 rel 的目录按根类型存入 Dirs）。
type Entry struct {
	Rel     string
	Attr    Attribution
	Dirs    map[string]string // kind → 该根的绝对目录（v1 下 cpu/memory 各一）
	ProcDir string            // 供 netns 取 cgroup.procs 的目录（unified/cpu 优先）
}

// Dir 按给定 kind 顺序返回第一个存在的 cgroup 目录；缺失返回 ""。
func (e Entry) Dir(kinds ...string) string {
	for _, k := range kinds {
		if d := e.Dirs[k]; d != "" {
			return d
		}
	}
	return ""
}

// Scan 有界扫描 cgroup 树：逐层 BFS、共享 MaxGroups 目录预算，只把能
// 解析出容器归属的目录收进 entries（按 rel 稳定排序，供测试断言）。
// maxGroups/maxDepth <= 0 时用包内默认值；返回的 truncated 表示触达上限。
func Scan(base string, maxGroups, maxDepth int) (entries []Entry, truncated bool) {
	if maxGroups <= 0 {
		maxGroups = DefaultMaxGroups
	}
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	roots := DetectRoots(base)
	if len(roots) == 0 {
		return nil, false
	}
	byRel := map[string]*Entry{}
	visited := 0

	for _, r := range roots {
		type node struct {
			abs   string
			depth int
		}
		queue := []node{{abs: r.Path, depth: 0}}
		for len(queue) > 0 {
			if visited >= maxGroups {
				truncated = true
				break
			}
			n := queue[0]
			queue = queue[1:]
			visited++

			rel, err := filepath.Rel(r.Path, n.abs)
			if err != nil || rel == "." {
				rel = ""
			}
			rel = filepath.ToSlash(rel)
			if rel != "" {
				if attr, ok := ParseAttribution(rel); ok {
					e := byRel[rel]
					if e == nil {
						e = &Entry{Rel: rel, Attr: attr, Dirs: map[string]string{}}
						byRel[rel] = e
					}
					e.Dirs[r.Kind] = n.abs
					if e.ProcDir == "" {
						e.ProcDir = n.abs
					}
				}
			}
			if n.depth >= maxDepth {
				continue
			}
			children, err := os.ReadDir(n.abs)
			if err != nil {
				continue
			}
			for _, de := range children {
				if de.IsDir() {
					queue = append(queue, node{
						abs:   filepath.Join(n.abs, de.Name()),
						depth: n.depth + 1,
					})
				}
			}
		}
		if truncated {
			break
		}
	}

	entries = make([]Entry, 0, len(byRel))
	for _, e := range byRel {
		entries = append(entries, *e)
	}
	// 按 rel 排序：输出与截断顺序稳定（同值排序、测试断言友好）。
	sortEntries(entries)
	return entries, truncated
}

// sortEntries 按 rel 升序（插入排序，规模受 MaxGroups 约束）。
func sortEntries(list []Entry) {
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].Rel < list[j-1].Rel; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
}

// FirstPID 在 cgroup 目录（含子目录，有界 depth 层）里找一个存活进程的
// pid，供读取其 netns 的 /proc/<pid>/net/*；找不到返回 ok=false（该容器
// 本轮不出网络行，绝不猜 netns）。
func FirstPID(dir string, maxDepth int) (int, bool) {
	if maxDepth <= 0 {
		maxDepth = DefaultMaxProcDepth
	}
	type node struct {
		abs   string
		depth int
	}
	queue := []node{{abs: dir, depth: 0}}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, name := range []string{"cgroup.procs", "tasks"} {
			raw, err := os.ReadFile(filepath.Join(n.abs, name))
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(raw), "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				if pid, err := strconv.Atoi(line); err == nil && pid > 0 {
					return pid, true
				}
			}
		}
		if n.depth >= maxDepth {
			continue
		}
		children, err := os.ReadDir(n.abs)
		if err != nil {
			continue
		}
		for _, de := range children {
			if de.IsDir() {
				queue = append(queue, node{
					abs:   filepath.Join(n.abs, de.Name()),
					depth: n.depth + 1,
				})
			}
		}
	}
	return 0, false
}
