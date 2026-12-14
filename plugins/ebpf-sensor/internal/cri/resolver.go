package cri

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// PodInfo 是富化输出的容器元数据（标签命名与 #15 建议方案字段一致；
// 与 system-monitor #42 的最终对齐待联调确认，见 README 诚实话）。
type PodInfo struct {
	ContainerID   string
	PodUID        string
	Namespace     string
	PodName       string
	ContainerName string
}

// Labels 把 PodInfo 转为事件标签（bpfevent 标签值均为标量）。
func (p PodInfo) Labels() map[string]any {
	out := map[string]any{
		"container_id":   p.ContainerID,
		"namespace":      p.Namespace,
		"pod_name":       p.PodName,
		"container_name": p.ContainerName,
	}
	if p.PodUID != "" {
		out["pod_uid"] = p.PodUID
	}
	return out
}

// socketCandidates 是常见 CRI socket 路径（存在性检测，按序取第一个）。
var socketCandidates = []string{
	"/run/containerd/containerd.sock",
	"/var/run/containerd/containerd.sock",
	"/run/crio/crio.sock",
	"/var/run/crio/crio.sock",
	"/run/k3s/containerd/containerd.sock",
}

// DetectSocket 返回第一个存在的 CRI socket 路径；无则返回空串
// （非容器环境整体跳过，不报错）。可注入 stat 便于单测。
func DetectSocket(stat func(string) (os.FileInfo, error)) string {
	if stat == nil {
		stat = os.Stat
	}
	for _, c := range socketCandidates {
		if fi, err := stat(c); err == nil && fi != nil && !fi.IsDir() {
			return c
		}
	}
	return ""
}

// Lister 抽象 CRI 查询（生产实现走 gRPC，测试注入假件）。
type Lister interface {
	// ListPods 返回 sandbox ID → (namespace, podName, podUID)。
	ListPods(ctx context.Context) (map[string][3]string, error)
	// ListContainers 返回 container ID → (sandboxID, containerName)。
	ListContainers(ctx context.Context) (map[string][2]string, error)
}

// PIDSource 提供「事件 pid → cgroup id」的命名空间无关解析（#63）。
// 事件里的 pid 属于内核初始 pid namespace，sensor 若运行在私有 pid
// namespace（kind 节点容器、无 hostPID 的 DaemonSet）里 /proc/<pid> 不存在，
// 必须由 BPF 侧（internal/cri/bpf/pidcg_kern.c）提供该映射。
type PIDSource interface {
	CgroupID(pid uint32) (uint64, bool)
}

// PathSource 提供「cgroup id → cgroup 路径」（cgroup v2 kernfs inode 号 →
// 路径，见 cgroupindex.go）。可选实现 Rebuild() error 以便刷新时重建。
type PathSource interface {
	Path(id uint64) (string, bool)
}

// pathRebuilder 是 PathSource 的可选扩展：批量刷新时重建索引。
type pathRebuilder interface {
	Rebuild() error
}

// Resolver 组合 cgroup 解析 + CRI 查询 + 短 TTL 缓存。
type Resolver struct {
	cgroup func(uint32) (string, error) // /proc/<pid>/cgroup 文本来源
	lister Lister                       // nil = 禁用（无 CRI 环境）

	mu          sync.Mutex
	byContainer map[string]cacheEntry
	lastRefresh time.Time
	refreshing  bool
	pidSrc      PIDSource // nil = 直接读 /proc（宿主拓扑旧行为）
	pathSrc     PathSource

	RefreshAfter time.Duration // 缓存批量刷新间隔（短 TTL 重试补全）
	EntryTTL     time.Duration // 正条目有效期
	NegativeTTL  time.Duration // 负缓存有效期（短生命周期容器窗口）
	MaxEntries   int           // 容器基数上限（超出全量失效，防标签爆炸）
}

type cacheEntry struct {
	info    PodInfo
	ok      bool // false = 负缓存（CRI 未能解析）
	expires time.Time
}

// ErrDisabled 表示无 CRI 环境（Resolver 未启用）。
var ErrDisabled = errors.New("cri resolver disabled (no CRI socket)")

// New 构造 Resolver；socket 为空（非容器环境）时返回 disabled 的 Resolver，
// Lookup/Labels 恒为未解析且不报错刷屏。
func New(socket string, lister Lister, refreshAfter, entryTTL, negativeTTL time.Duration) *Resolver {
	r := &Resolver{
		cgroup:       ReadProcCgroup,
		RefreshAfter: refreshAfter,
		EntryTTL:     entryTTL,
		NegativeTTL:  negativeTTL,
		MaxEntries:   8192,
		byContainer:  map[string]cacheEntry{},
	}
	if socket != "" && lister != nil {
		r.lister = lister
	}
	if r.RefreshAfter <= 0 {
		r.RefreshAfter = 5 * time.Second
	}
	if r.EntryTTL <= 0 {
		r.EntryTTL = 30 * time.Second
	}
	if r.NegativeTTL <= 0 {
		r.NegativeTTL = 10 * time.Second
	}
	return r
}

// Enabled 报告 Resolver 是否可用（socket + lister 齐备）。
func (r *Resolver) Enabled() bool { return r.lister != nil }

// AttachBPFIndex 启用 BPF 侧 pid→cgroup id 记录器与 cgroup id→路径索引
// （#63：事件 pid 属初始 pid namespace，私有 pid namespace 内 /proc/<pid>
// 不存在，直接读 /proc 的通路对这类拓扑整体失效）。任一环节不可用（内核
// 过老、无 BPF 权限、非 cgroup v2）返回错误且不改变现有行为——保持直接
// 读 /proc 的旧行为（宿主拓扑下依旧正确）。返回的 stop 幂等释放资源。
func (r *Resolver) AttachBPFIndex() (stop func(), err error) {
	if !r.Enabled() {
		return nil, errors.New("cri resolver disabled")
	}
	rec, err := openPIDRecorder()
	if err != nil {
		return nil, err
	}
	idx, err := NewCgroupPathIndex("")
	if err != nil {
		_ = rec.Close()
		return nil, err
	}
	if err := idx.Rebuild(); err != nil {
		_ = rec.Close()
		return nil, fmt.Errorf("cgroup path index: %w", err)
	}
	r.mu.Lock()
	r.pidSrc = rec
	r.pathSrc = idx
	r.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			if r.pidSrc == PIDSource(rec) {
				r.pidSrc, r.pathSrc = nil, nil
			}
			r.mu.Unlock()
			_ = rec.Close()
		})
	}, nil
}

// PIDSourceName 返回 pid 解析通道名（cri.status 诊断用）。
func (r *Resolver) PIDSourceName() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.pidSrc != nil && r.pathSrc != nil:
		return "bpf-cgroup-id"
	case r.lister != nil:
		return "proc-direct"
	default:
		return "disabled"
	}
}

// cgroupLine 返回 pid 所在 cgroup 的 "0::/path" 形态行。
// 第二返回值 stale=true 表示「BPF 索引未命中且缓存可能过期」，调用方应在
// 刷新后重试一次；false 表示结论已定（未解析即未解析，无需刷新）。
func (r *Resolver) cgroupLine(pid uint32) (string, bool) {
	r.mu.Lock()
	pidSrc, pathSrc := r.pidSrc, r.pathSrc
	r.mu.Unlock()

	if pidSrc != nil && pathSrc != nil {
		if cgid, hit := pidSrc.CgroupID(pid); hit {
			if p, ok := pathSrc.Path(cgid); ok && p != "" {
				return "0::" + p, false
			}
			return "", true // cgroup id 未收录：路径索引可能过期，刷新重建后重试
		}
		// BPF 未记录该 pid（启动后尚未切出 CPU）→ 回退直接读 /proc；
		// 陈旧标记交给调用方触发一次刷新（也顺带自愈 map 基数）。
		line, ok := r.directCgroupLine(pid)
		return line, !ok
	}
	return r.directCgroupLine(pid)
}

// directCgroupLine 直接读 /proc/<pid>/cgroup（宿主拓扑的旧行为）。
func (r *Resolver) directCgroupLine(pid uint32) (string, bool) {
	text, err := r.cgroup(pid)
	if err != nil {
		return "", false // 宿主进程无 cgroup 或已退出：未解析
	}
	line, err := ReadCgroupPath(func(uint32) (string, error) { return text, nil }, pid)
	if err != nil {
		return "", false
	}
	return line, false
}

// maybeRefresh 在距上次批量刷新 ≥ RefreshAfter 时执行一次刷新（单飞，
// 防惊群）。返回是否执行了刷新。
func (r *Resolver) maybeRefresh() bool {
	r.mu.Lock()
	if r.refreshing || time.Since(r.lastRefresh) < r.RefreshAfter {
		r.mu.Unlock()
		return false
	}
	r.refreshing = true
	r.mu.Unlock()
	r.refresh(time.Now())
	return true
}

// Lookup 按 pid 解析容器元数据；未解析返回 ok=false（调用方省略标签，
// 绝不猜测）。非容器环境恒 false 且无错误（不刷屏）。
func (r *Resolver) Lookup(pid uint32) (PodInfo, bool, error) {
	if !r.Enabled() {
		return PodInfo{}, false, nil
	}
	line, stale := r.cgroupLine(pid)
	if line == "" {
		if stale && r.maybeRefresh() {
			line, _ = r.cgroupLine(pid)
		}
		if line == "" {
			return PodInfo{}, false, nil
		}
	}
	ref, ok := ParseCgroupRef(line)
	if !ok || ref.ID == "" {
		return PodInfo{}, false, nil // 非容器进程（宿主直跑）：未解析
	}

	r.mu.Lock()
	now := time.Now()
	if e, hit := r.byContainer[ref.ID]; hit && now.Before(e.expires) {
		r.mu.Unlock()
		return e.info, e.ok, nil
	}
	r.mu.Unlock()
	// 缓存过期/未命中：短 TTL 到点则批量刷新一次（单飞，防惊群）。
	if r.maybeRefresh() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if e, hit := r.byContainer[ref.ID]; hit {
			return e.info, e.ok, nil
		}
	}
	return PodInfo{}, false, nil
}

// refresh 重建 cgroup id→路径索引、拉取 CRI 全量并重建容器映射（失败时
// 保留旧缓存并缩短下一次重试）。
func (r *Resolver) refresh(now time.Time) {
	defer func() {
		r.mu.Lock()
		r.refreshing = false
		r.lastRefresh = time.Now()
		r.mu.Unlock()
	}()
	// 1) cgroup id → 路径索引先重建（新容器目录出现/消失），失败保留旧索引。
	r.mu.Lock()
	pathSrc := r.pathSrc
	r.mu.Unlock()
	if rb, ok := pathSrc.(pathRebuilder); ok {
		_ = rb.Rebuild()
	}
	// 2) CRI 全量。
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	pods, err := r.lister.ListPods(ctx)
	if err != nil {
		return // 保留旧缓存；RefreshAfter 自然重试
	}
	containers, err := r.lister.ListContainers(ctx)
	if err != nil {
		return
	}

	out := make(map[string]cacheEntry, len(containers))
	for cid, pair := range containers {
		sandboxID, cname := pair[0], pair[1]
		info := PodInfo{ContainerID: cid, ContainerName: cname}
		if meta, ok := pods[sandboxID]; ok {
			info.Namespace, info.PodName, info.PodUID = meta[0], meta[1], meta[2]
		}
		out[cid] = cacheEntry{info: info, ok: true, expires: now.Add(r.EntryTTL)}
	}
	// 短生命周期容器：本轮 CRI 查不到的旧条目按负缓存短 TTL 保留补全窗口，
	// 到期后整体回收（基数可控）。
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(out) > r.MaxEntries {
		r.byContainer = map[string]cacheEntry{} // 基数爆炸保护：宁缺毋滥
		return
	}
	for cid, old := range r.byContainer {
		if _, exists := out[cid]; !exists && old.ok && now.Before(old.expires) {
			out[cid] = cacheEntry{info: old.info, ok: true, expires: now.Add(r.NegativeTTL)}
		}
	}
	r.byContainer = out
}

// Labels 是 Lookup 的标签形态；未解析返回 nil（事件不带容器标签）。
func (r *Resolver) Labels(pid uint32) map[string]any {
	info, ok, _ := r.Lookup(pid)
	if !ok {
		return nil
	}
	return info.Labels()
}

// Status 返回结构化状态（cmd/sensor 的 cri.status 记录用）。
func (r *Resolver) Status() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	okCount := 0
	for _, e := range r.byContainer {
		if e.ok {
			okCount++
		}
	}
	pidSource := "disabled"
	switch {
	case r.pidSrc != nil && r.pathSrc != nil:
		pidSource = "bpf-cgroup-id"
	case r.lister != nil:
		pidSource = "proc-direct"
	}
	out := map[string]any{
		"enabled":        r.Enabled(),
		"pid_source":     pidSource,
		"cached":         len(r.byContainer),
		"cached_ok":      okCount,
		"refresh_after":  r.RefreshAfter.Seconds(),
		"entry_ttl":      r.EntryTTL.Seconds(),
		"negative_ttl":   r.NegativeTTL.Seconds(),
	}
	if idx, ok := r.pathSrc.(*CgroupPathIndex); ok {
		out["cgroup_paths"] = idx.Len()
	}
	return out
}

// String 仅供调试。
func (r *Resolver) String() string { return fmt.Sprintf("cri.Resolver(enabled=%v)", r.Enabled()) }
