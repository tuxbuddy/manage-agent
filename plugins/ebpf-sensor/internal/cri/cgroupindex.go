package cri

// cgroupindex.go —— cgroup id → cgroup 路径的用户态索引（manage-agent#63）。
//
// BPF 侧（pidcg_kern.c）记录的是 bpf_get_current_cgroup_id()：cgroup v2
// kernfs 节点的 inode 号，全局唯一且与 pid namespace 无关。本文件把
// /sys/fs/cgroup 树遍历一遍，用 stat(st_ino) 建立 id → 相对路径映射；
// 拿到路径后即可复用 ParseCgroupRef 解析容器 ID。
//
// 注意：sensor 可能处于私有 cgroup namespace（kind 节点容器）——挂载根
// 显示的是该 ns 的子树，但目录 inode 号仍是全局 kernfs id，与 BPF 侧同源，
// 映射依旧成立；不在子树内的 cgroup（宿主其它容器）查不到 → 如实返回未
// 解析（那些进程本就不属于本机 CRI 可见的容器）。

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// DefaultCgroup2Root 是 cgroup v2 的常规挂载点。
const DefaultCgroup2Root = "/sys/fs/cgroup"

// CgroupPathIndex 把 cgroup id 映射为以 "/" 开头的 cgroup 路径。
// 构造后需调用 Rebuild 填充；并发安全。
type CgroupPathIndex struct {
	root string

	mu   sync.Mutex
	byID map[uint64]string
}

// NewCgroupPathIndex 以 root（空串 = DefaultCgroup2Root）构造索引。
// root 不是 cgroup v2 挂载根（缺 cgroup.controllers，如纯 cgroup v1 主机）
// 时返回错误——调用方应保持「直接读 /proc」的旧行为。
func NewCgroupPathIndex(root string) (*CgroupPathIndex, error) {
	if root == "" {
		root = DefaultCgroup2Root
	}
	if _, err := os.Stat(filepath.Join(root, "cgroup.controllers")); err != nil {
		return nil, fmt.Errorf("cgroup v2 root %s: %w", root, err)
	}
	return &CgroupPathIndex{root: root, byID: map[uint64]string{}}, nil
}

// Root 返回索引遍历的挂载根（测试用）。
func (i *CgroupPathIndex) Root() string { return i.root }

// Rebuild 全量重建索引：遍历 root 下全部目录，stat 取 inode 号。
// 个别目录不可读不致命（跳过）；root 本身消失才返回错误。
func (i *CgroupPathIndex) Rebuild() error {
	byID := make(map[uint64]string, 1024)
	err := filepath.WalkDir(i.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		rel, rerr := filepath.Rel(i.root, path)
		if rerr != nil {
			return nil
		}
		if rel == "." {
			rel = ""
		}
		byID[uint64(st.Ino)] = "/" + rel
		return nil
	})
	if err != nil {
		return err
	}
	i.mu.Lock()
	i.byID = byID
	i.mu.Unlock()
	return nil
}

// Path 返回 cgroup id 对应的 cgroup 路径；未收录返回 ok=false。
func (i *CgroupPathIndex) Path(id uint64) (string, bool) {
	if i == nil {
		return "", false
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	p, ok := i.byID[id]
	return p, ok
}

// Len 返回已收录的条目数（cri.status 诊断用）。
func (i *CgroupPathIndex) Len() int {
	if i == nil {
		return 0
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	return len(i.byID)
}
