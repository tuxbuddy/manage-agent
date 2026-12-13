package reclaim

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// ifindexResolver 把网络 ifindex 解析为接口名（/sys/class/net/*/ifindex）。
// 解析失败时回退为 "if<index>"（保留事实编号，不编造设备名）；
// 结果缓存（接口重命名少见，进程生命周期刷新一次足够）。
type ifindexResolver struct {
	dir     string
	mu      sync.Mutex
	byIndex map[uint32]string
	scanned bool
}

func newIfindexResolver(dir string) *ifindexResolver {
	if dir == "" {
		dir = "/sys/class/net"
	}
	return &ifindexResolver{dir: dir, byIndex: map[uint32]string{}}
}

// resolve 返回接口名；未知 ifindex 返回 "if<N>"（ok 恒真，标签可用）。
func (r *ifindexResolver) resolve(idx uint32) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.scanned {
		r.scanned = true
		r.scanLocked()
	}
	if name, ok := r.byIndex[idx]; ok {
		return name, true
	}
	return "if" + strconv.FormatUint(uint64(idx), 10), true
}

func (r *ifindexResolver) scanLocked() {
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return // /sys/class/net 不可读：保留 if<N> 回退，不报错刷屏
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(r.dir, e.Name(), "ifindex"))
		if err != nil {
			continue
		}
		idx, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 32)
		if err != nil {
			continue
		}
		r.byIndex[uint32(idx)] = e.Name()
	}
}
