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

// Resolver 组合 cgroup 解析 + CRI 查询 + 短 TTL 缓存。
type Resolver struct {
	cgroup func(uint32) (string, error) // /proc/<pid>/cgroup 文本来源
	lister Lister                       // nil = 禁用（无 CRI 环境）

	mu          sync.Mutex
	byContainer map[string]cacheEntry
	lastRefresh time.Time
	refreshing  bool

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

// Lookup 按 pid 解析容器元数据；未解析返回 ok=false（调用方省略标签，
// 绝不猜测）。非容器环境恒 false 且无错误（不刷屏）。
func (r *Resolver) Lookup(pid uint32) (PodInfo, bool, error) {
	if !r.Enabled() {
		return PodInfo{}, false, nil
	}
	text, err := r.cgroup(pid)
	if err != nil {
		return PodInfo{}, false, nil // 宿主进程无 cgroup 或已退出：未解析
	}
	line, err := ReadCgroupPath(func(uint32) (string, error) { return text, nil }, pid)
	if err != nil {
		return PodInfo{}, false, nil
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
	// 缓存过期：短 TTL 到点则批量刷新一次（单飞，防惊群）。
	shouldRefresh := !r.refreshing && now.Sub(r.lastRefresh) >= r.RefreshAfter
	if shouldRefresh {
		r.refreshing = true
	}
	r.mu.Unlock()
	if shouldRefresh {
		r.refresh(now)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if e, hit := r.byContainer[ref.ID]; hit {
		return e.info, e.ok, nil
	}
	return PodInfo{}, false, nil
}

// refresh 拉取 CRI 全量并重建容器映射（失败时保留旧缓存并缩短下一次重试）。
func (r *Resolver) refresh(now time.Time) {
	defer func() {
		r.mu.Lock()
		r.refreshing = false
		r.lastRefresh = time.Now()
		r.mu.Unlock()
	}()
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
	return map[string]any{
		"enabled":        r.Enabled(),
		"cached":         len(r.byContainer),
		"cached_ok":      okCount,
		"refresh_after":  r.RefreshAfter.Seconds(),
		"entry_ttl":      r.EntryTTL.Seconds(),
		"negative_ttl":   r.NegativeTTL.Seconds(),
	}
}

// String 仅供调试。
func (r *Resolver) String() string { return fmt.Sprintf("cri.Resolver(enabled=%v)", r.Enabled()) }
