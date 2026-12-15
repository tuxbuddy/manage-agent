package bridge

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// SeriesRegistry 做跨 exporter 重名冲突检测（#97：同名+同标签集 → 拒绝）。
//
// 键 = 指标名 + 排序后的标签集签名；值 = 首个注册的 exporter（owner）。
// 同名不同标签集允许共存（D3：保留上游原名，只有真冲突才拒绝）；
// 同一 exporter 重复注册同一签名是幂等操作（同一轮里的去重也复用它）。
// 冲突在首次抓取时即暴露（Runtime 启动期先做一轮校验抓取），被拒绝的
// exporter 记 unsupported（ReasonDuplicateSeries）并停止，不静默。
type SeriesRegistry struct {
	mu     sync.Mutex
	owners map[string]string // signature -> owner exporter name
}

// NewSeriesRegistry 构造注册表。
func NewSeriesRegistry() *SeriesRegistry {
	return &SeriesRegistry{owners: make(map[string]string)}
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
func (r *SeriesRegistry) Claim(exporter, name string, labels map[string]string) error {
	sig := SeriesSignature(name, labels)
	r.mu.Lock()
	defer r.mu.Unlock()
	owner, ok := r.owners[sig]
	if ok {
		if owner == exporter {
			return nil
		}
		return &ConflictError{Name: name, Owner: owner, Challenger: exporter}
	}
	r.owners[sig] = exporter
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
		}
	}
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
