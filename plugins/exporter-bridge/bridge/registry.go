package bridge

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// SeriesRegistry 做跨 exporter 重名冲突检测（#97：同名+同标签集 → 拒绝）。
//
// 键 = 指标名 + 排序后的标签集签名；值 = 首个注册的 exporter（owner）。
// 同名不同标签集允许共存（D3：保留上游原名，只有真冲突才拒绝）；
// 同一 exporter 重复注册同一签名是幂等操作（同一轮里的去重也复用它）。
// 冲突在首次抓取时即暴露（Runtime 启动期先做一轮校验抓取），被拒绝的
// exporter 记 unsupported（ReasonDuplicateSeries）并停止，不静默。
//
// owners 的回收（#122）：签名到认领时刻的映射随每轮抓取刷新，
// SweepIdle 淘汰长期不再出现的签名——标签值有抖动的 exporter（如请求
// 路径、设备名做标签）此前会让 owners 无界增长。
type SeriesRegistry struct {
	mu       sync.Mutex
	owners   map[string]string    // signature -> owner exporter name
	lastSeen map[string]time.Time // signature -> 最近一次认领时刻
}

// NewSeriesRegistry 构造注册表。
func NewSeriesRegistry() *SeriesRegistry {
	return &SeriesRegistry{
		owners:   make(map[string]string),
		lastSeen: make(map[string]time.Time),
	}
}

// ConflictError 是跨 exporter 重名冲突。
type ConflictError struct {
	Name       string // 冲突指标名
	Owner      string // 先注册的 exporter
	Challenger string // 后注册、被拒绝的 exporter
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("duplicate series %q: already owned by exporter %q, rejected for %q",
		e.Name, e.Owner, e.Challenger)
}

// Claim 注册一条序列签名；无冲突返回 nil，冲突返回 *ConflictError。
// 幂等命中同时刷新签名的认领时刻（活跃序列不会被 SweepIdle 淘汰）。
func (r *SeriesRegistry) Claim(exporter, name string, labels map[string]string) error {
	sig := SeriesSignature(name, labels)
	r.mu.Lock()
	defer r.mu.Unlock()
	owner, ok := r.owners[sig]
	if ok {
		if owner == exporter {
			r.lastSeen[sig] = time.Now()
			return nil
		}
		return &ConflictError{Name: name, Owner: owner, Challenger: exporter}
	}
	r.owners[sig] = exporter
	r.lastSeen[sig] = time.Now()
	return nil
}

// Release 释放某 exporter 拥有的全部签名（该 exporter 停止时调用，
// 让同名指标可以随后被其他 exporter 接管）。
func (r *SeriesRegistry) Release(exporter string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for sig, owner := range r.owners {
		if owner == exporter {
			delete(r.owners, sig)
			delete(r.lastSeen, sig)
		}
	}
}

// SweepIdle 淘汰超过 idle 时长未被再次认领的签名（#122）：被淘汰的签名
// 之后再次出现时按新序列重新认领。idle<=0 时不做任何事（防御调用方误传）。
// 返回淘汰的签名数。
func (r *SeriesRegistry) SweepIdle(idle time.Duration) int {
	if idle <= 0 {
		return 0
	}
	cutoff := time.Now().Add(-idle)
	r.mu.Lock()
	defer r.mu.Unlock()
	removed := 0
	for sig, seen := range r.lastSeen {
		if seen.Before(cutoff) {
			delete(r.owners, sig)
			delete(r.lastSeen, sig)
			removed++
		}
	}
	return removed
}

// SeriesSignature 计算指标名 + 标签集的冲突检测签名（稳定排序）。
func SeriesSignature(name string, labels map[string]string) string {
	if len(labels) == 0 {
		return name
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(name)
	for _, k := range keys {
		b.WriteString("\x1f")
		b.WriteString(k)
		b.WriteString("=")
		b.WriteString(labels[k])
	}
	return b.String()
}
