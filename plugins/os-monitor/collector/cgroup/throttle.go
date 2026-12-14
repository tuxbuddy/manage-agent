// Package cgroup 采集 cgroup CPU 节流统计（cpu.stat），为控制面产出
// cpu.throttling 证据（manage-service#47：「业务慢但 CPU 不高」标杆场景里
// 缺失的 Throttling 一路）。
//
// 口径（对齐 system-monitor crates/monitor-linux/src/cgroup.rs 的
// parse_cpu_stat / throttle_ratio，只读参考）：
//   - cpu.stat 三键 nr_periods / nr_throttled / throttled_usec 齐备才算有效，
//     缺键（权限、非 cgroup 目录、控制器未启用）→ 该组跳过，绝不伪造读数；
//   - cgroup v1（/sys/fs/cgroup/cpu{,cpuacct}/…）与 v2（/sys/fs/cgroup/…，
//     以 cgroup.controllers 判定）双口径发现，解析函数共用；
//   - rate = 窗口增量 Δnr_throttled / Δnr_periods × 100（percent，与
//     evidence-contract §2 样例同口径），只在 Δnr_throttled > 0 时产出——
//     窗口内确实发生了节流才是事件，无节流不发帧。
//
// 高基数控制（契约 §7 / 本单判据1）：单轮扫描目录数 ≤ maxGroups、发射
// 条数 ≤ topK（按 Δnr_throttled 降序截断）、首跑只建基线不发射。
package cgroup

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// 默认上限（配置可覆盖；负值在配置层表达为关闭）。
const (
	DefaultMaxGroups = 512 // 单轮扫描的 cgroup 目录上限
	DefaultMaxDepth  = 8   // 扫描深度上限（kubepods 路径 ≤ 4 层）
	DefaultTopK      = 16  // 单轮发射的节流 cgroup 条数上限
)

// CpuStat 是 cpu.stat 的三键计数器（与 system-monitor CpuStat 同口径）。
type CpuStat struct {
	NrPeriods     uint64
	NrThrottled   uint64
	ThrottledUSec uint64
}

// containerIDRe 匹配 cgroup 路径里的容器运行时 ID（docker/containerd 的
// 64 位十六进制 ID；pod uid 带连字符不会误配）。
var containerIDRe = regexp.MustCompile(`([0-9a-f]{64})`)

// ParseCpuStat 解析 cpu.stat：三键齐备才算有效（异常行忽略，缺键 → false）。
// 与 system-monitor monitor-linux::cgroup::parse_cpu_stat 逐键同语义。
func ParseCpuStat(text string) (CpuStat, bool) {
	var out CpuStat
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		it := strings.Fields(line)
		if len(it) != 2 {
			continue
		}
		v, err := strconv.ParseUint(it[1], 10, 64)
		if err != nil {
			continue // 异常行忽略（与 system-monitor 同口径）
		}
		switch it[0] {
		case "nr_periods":
			out.NrPeriods = v
			seen["nr_periods"] = true
		case "nr_throttled":
			out.NrThrottled = v
			seen["nr_throttled"] = true
		case "throttled_usec":
			out.ThrottledUSec = v
			seen["throttled_usec"] = true
		}
	}
	return out, len(seen) == 3
}

// root 是一个可枚举的 cgroup 挂载根（v1 控制器挂载或 v2 统一层）。
type root struct {
	version string // "v1" / "v2"
	path    string
}

// detectRoots 发现本机的 cgroup 挂载根：
//   - v2 统一层：base/cgroup.controllers 存在 → 整个 base 即 v2 根；
//   - v1：base/cpu,cpuacct 与 base/cpu 存在即候选（发行版挂载点两种命名）。
//
// 都不存在 → 返回空（源不可用，调用方按 unsupported 显式上报，不伪造）。
func detectRoots(base string) []root {
	if _, err := os.Stat(filepath.Join(base, "cgroup.controllers")); err == nil {
		return []root{{version: "v2", path: base}}
	}
	var out []root
	for _, name := range []string{"cpu,cpuacct", "cpu"} {
		if fi, err := os.Stat(filepath.Join(base, name)); err == nil && fi.IsDir() {
			out = append(out, root{version: "v1", path: filepath.Join(base, name)})
		}
	}
	return out
}

// Options 是采集器配置（零值字段在 New 里补默认）。
type Options struct {
	// BaseDir cgroup 挂载根（生产 /sys/fs/cgroup；单测注入 fixture 树）。
	BaseDir string
	// MaxGroups 单轮扫描的目录上限。
	MaxGroups int
	// MaxDepth 扫描深度上限（根为 0）。
	MaxDepth int
	// TopK 单轮发射的节流条数上限（按 Δnr_throttled 降序）。
	TopK int
}

// Group 是一个窗口内发生节流的 cgroup（已按增量降序截断到 TopK）。
type Group struct {
	Path             string  // cgroup 路径（维度之一）
	Version          string  // "v1" / "v2"
	ContainerID      string  // 路径中可提取的容器 ID（无则空）
	DeltaPeriods     uint64  // Δnr_periods
	DeltaThrottled   uint64  // Δnr_throttled
	DeltaThrottledUS uint64  // Δthrottled_usec
	RatePercent      float64 // Δnr_throttled / Δnr_periods × 100
}

// Result 是一轮采集结论。
type Result struct {
	// Available 表示 cgroup 源可读（false 时 Reason 说明原因）。
	Available bool
	Reason    string
	// Baseline 表示本轮只建立基线（首跑无增量），不产出事件。
	Baseline bool
	// Groups 本轮发生节流的 cgroup（已截断到 TopK）。
	Groups []Group
	// Scanned 是本轮实际读到有效 cpu.stat 的 cgroup 数。
	Scanned int
	// Truncated 表示扫描触达 MaxGroups 上限（后续目录本轮跳过）。
	Truncated bool
}

// Collector 持有上一轮 cpu.stat 基线，按窗口做增量节流判定。
type Collector struct {
	opts Options
	prev map[string]CpuStat
}

// New 构造采集器并补齐默认上限。
func New(opts Options) *Collector {
	if opts.BaseDir == "" {
		opts.BaseDir = "/sys/fs/cgroup"
	}
	if opts.MaxGroups <= 0 {
		opts.MaxGroups = DefaultMaxGroups
	}
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = DefaultMaxDepth
	}
	if opts.TopK <= 0 {
		opts.TopK = DefaultTopK
	}
	return &Collector{opts: opts, prev: map[string]CpuStat{}}
}

// saturatingDiff 计算计数器增量：回绕/重置（cur < last）按 0 处理，
// 绝不产生下溢的巨大假值（与 os-monitor cpu usage 的 safeDiff 同口径）。
func saturatingDiff(cur, last uint64) uint64 {
	if cur < last {
		return 0
	}
	return cur - last
}

// Collect 扫描一轮 cgroup cpu.stat 并给出窗口增量节流结论。
// 首跑（无基线）只建基线：Baseline=true、Groups 为空。
func (c *Collector) Collect() Result {
	roots := detectRoots(c.opts.BaseDir)
	if len(roots) == 0 {
		return Result{Available: false,
			Reason: "cgroup 挂载根不可用（v1/v2 均未在 " + c.opts.BaseDir + " 发现）"}
	}
	versionOf := func(p string) string {
		for _, r := range roots {
			if p == r.path || strings.HasPrefix(p, r.path+string(os.PathSeparator)) {
				return r.version
			}
		}
		return ""
	}

	var (
		cur       = map[string]CpuStat{}
		scanned   int
		visited   int
		truncated bool
	)
	// BFS 枚举：逐层展开，访问目录数触达 MaxGroups 即停（有界扫描，防
	// 无 cpu.stat 的深树把队列撑爆）。
	type node struct {
		path  string
		depth int
	}
	queue := make([]node, 0, 16)
	for _, r := range roots {
		queue = append(queue, node{path: r.path, depth: 0})
	}
	for len(queue) > 0 {
		if visited >= c.opts.MaxGroups {
			truncated = true
			break
		}
		n := queue[0]
		queue = queue[1:]
		visited++
		// 读取本目录 cpu.stat（缺文件/缺键 → 跳过，不伪造）。
		if raw, err := os.ReadFile(filepath.Join(n.path, "cpu.stat")); err == nil {
			if st, ok := ParseCpuStat(string(raw)); ok {
				cur[n.path] = st
				scanned++
			}
		}
		if n.depth >= c.opts.MaxDepth {
			continue
		}
		entries, err := os.ReadDir(n.path)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				queue = append(queue, node{path: filepath.Join(n.path, e.Name()), depth: n.depth + 1})
			}
		}
	}

	res := Result{Available: true, Scanned: scanned, Truncated: truncated}
	if len(c.prev) == 0 {
		// 首跑：只建基线（无从谈增量，绝不把累计值当窗口值发出去）。
		c.prev = cur
		res.Baseline = true
		return res
	}

	for path, st := range cur {
		last, ok := c.prev[path]
		if !ok {
			// 本轮才出现的 cgroup：并入基线，下一轮才有增量。
			continue
		}
		dPeriods := saturatingDiff(st.NrPeriods, last.NrPeriods)
		dThrottled := saturatingDiff(st.NrThrottled, last.NrThrottled)
		dThrottledUS := saturatingDiff(st.ThrottledUSec, last.ThrottledUSec)
		if dThrottled == 0 {
			continue // 窗口内没有节流周期 → 不是事件
		}
		var rate float64
		if dPeriods > 0 {
			rate = float64(dThrottled) / float64(dPeriods) * 100.0
		}
		res.Groups = append(res.Groups, Group{
			Path:             path,
			Version:          versionOf(path),
			ContainerID:      containerIDFromPath(path),
			DeltaPeriods:     dPeriods,
			DeltaThrottled:   dThrottled,
			DeltaThrottledUS: dThrottledUS,
			RatePercent:      rate,
		})
	}
	// 基线整体滚动到本轮快照（消失的 cgroup 自然淘汰，基线有界 ≤ MaxGroups）。
	c.prev = cur

	// Top-K 截断：Δnr_throttled 降序（节流最重的优先），同值按路径稳定排序。
	sort.Slice(res.Groups, func(i, j int) bool {
		if res.Groups[i].DeltaThrottled != res.Groups[j].DeltaThrottled {
			return res.Groups[i].DeltaThrottled > res.Groups[j].DeltaThrottled
		}
		return res.Groups[i].Path < res.Groups[j].Path
	})
	if len(res.Groups) > c.opts.TopK {
		res.Groups = res.Groups[:c.opts.TopK]
	}
	return res
}

// containerIDFromPath 从 cgroup 路径提取 64 位容器运行时 ID（best-effort，
// 提取不到返回空——容器维度缺席显式为空，不猜）。
func containerIDFromPath(p string) string {
	m := containerIDRe.FindStringSubmatch(p)
	if m == nil {
		return ""
	}
	return m[1]
}
