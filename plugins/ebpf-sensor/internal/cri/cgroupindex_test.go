package cri

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// inodeOf 取目录 inode 号（= cgroup v2 的 cgroup id）。
func inodeOf(fi os.FileInfo) uint64 {
	return uint64(fi.Sys().(*syscall.Stat_t).Ino)
}

// mkCgroup2Fixture 在 tmp 根下搭一个最小 cgroup v2 树：
//
//	cgroup.controllers（v2 标记）
//	kubelet.slice/…/cri-containerd-<64hex>.scope/
//	system.slice/ssh.service/
func mkCgroup2Fixture(t *testing.T) (root, scopeDir string) {
	t.Helper()
	root = t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "cgroup.controllers"), []byte("cpu memory\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const cid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	scopeDir = filepath.Join(root,
		"kubelet.slice", "kubelet-kubepods.slice",
		"kubelet-kubepods-burstable.slice",
		"kubelet-kubepods-burstable-pod632ae3d4_d7f5_4fb0_8a4f_ded92e4b3a71.slice",
		"cri-containerd-"+cid+".scope")
	if err := os.MkdirAll(scopeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "system.slice", "ssh.service"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root, scopeDir
}

func dirInode(t *testing.T, dir string) uint64 {
	t.Helper()
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	return inodeOf(fi)
}

func TestCgroupPathIndexRebuildAndLookup(t *testing.T) {
	root, scopeDir := mkCgroup2Fixture(t)
	idx, err := NewCgroupPathIndex(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := idx.Rebuild(); err != nil {
		t.Fatal(err)
	}
	want := "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/" +
		"kubelet-kubepods-burstable-pod632ae3d4_d7f5_4fb0_8a4f_ded92e4b3a71.slice/" +
		"cri-containerd-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope"
	got, ok := idx.Path(dirInode(t, scopeDir))
	if !ok || got != want {
		t.Fatalf("Path = %q ok=%v, want %q", got, ok, want)
	}
	// 根自身也应收录（路径 "/"）。
	if p, ok := idx.Path(dirInode(t, root)); !ok || p != "/" {
		t.Fatalf("根 cgroup Path = %q ok=%v, want /", p, ok)
	}
	// 未知 id 未命中。
	if _, ok := idx.Path(0xdeadbeef); ok {
		t.Fatal("未知 cgroup id 不应命中")
	}
	if idx.Len() < 3 {
		t.Fatalf("索引条目过少: %d", idx.Len())
	}
}

func TestNewCgroupPathIndexRejectsNonV2(t *testing.T) {
	// 无 cgroup.controllers → 不是 cgroup v2 挂载根（如纯 v1 主机）。
	if _, err := NewCgroupPathIndex(t.TempDir()); err == nil {
		t.Fatal("非 cgroup v2 根应报错")
	}
	// 缺省根在测试机上不可控，仅验证空串走默认路径不 panic（可能成功也可能
	// 报错，取决于运行环境）。
	_, _ = NewCgroupPathIndex("")
}
