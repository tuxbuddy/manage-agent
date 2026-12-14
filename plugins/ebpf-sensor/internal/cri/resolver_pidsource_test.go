package cri

import (
	"errors"
	"testing"
	"time"
)

// ---- BPF pid→cgroup id 通路（#63：私有 pid namespace 拓扑） ----

// fakePIDSource 模拟 BPF 记录器：pid（初始 ns 编号）→ cgroup id。
type fakePIDSource map[uint32]uint64

func (f fakePIDSource) CgroupID(pid uint32) (uint64, bool) {
	v, ok := f[pid]
	return v, ok
}

// fakePathSource 模拟 cgroup id→路径索引；Rebuild 计数并可注入补全行为。
type fakePathSource struct {
	paths   map[uint64]string
	rebuild func()
	builds  int
}

func (f *fakePathSource) Path(id uint64) (string, bool) {
	p, ok := f.paths[id]
	return p, ok
}

func (f *fakePathSource) Rebuild() error {
	f.builds++
	if f.rebuild != nil {
		f.rebuild()
	}
	return nil
}

// rootPID 是「初始 pid namespace」里的事件 pid：/proc 下不存在（模拟 kind
// 节点容器内 /proc/<根pid> ENOENT）。
const rootPID = uint32(64086)

func errCgroup(uint32) (string, error) { return "", errors.New("no such process") }

// TestResolverBPFIndexLookup 断言：事件 pid 不在本机 /proc 时，走
// BPF pid→cgroup id → 路径索引 → CRI 的完整通路拿到标签。
func TestResolverBPFIndexLookup(t *testing.T) {
	const cid = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	l := &fakeLister{
		pods:       map[string][3]string{"sb1": {"prod", "web", "11111111-2222-3333-4444-555555555555"}},
		containers: map[string][2]string{cid: {"sb1", "app"}},
	}
	r := newFastResolver(l)
	r.cgroup = errCgroup // /proc/<根pid> 不存在
	r.pidSrc = fakePIDSource{rootPID: 0x1234}
	r.pathSrc = &fakePathSource{paths: map[uint64]string{
		0x1234: "/kubepods.slice/kubepods-pod11111111-2222-3333-4444-555555555555.slice/cri-containerd-" + cid + ".scope",
	}}

	labels := r.Labels(rootPID)
	if labels == nil {
		t.Fatal("BPF 索引通路应解析出标签")
	}
	if labels["namespace"] != "prod" || labels["pod_name"] != "web" ||
		labels["container_id"] != cid || labels["pod_uid"] != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("标签错误: %v", labels)
	}
	if st := r.Status(); st["pid_source"] != "bpf-cgroup-id" {
		t.Fatalf("pid_source = %v, want bpf-cgroup-id", st["pid_source"])
	}
}

// TestResolverBPFPathMissRefreshes 断言：cgroup id 未收录时触发一次刷新
// （重建路径索引 + CRI）并在同一次 Lookup 内补全命中；刷新受限速保护。
func TestResolverBPFPathMissRefreshes(t *testing.T) {
	const cid = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	l := &fakeLister{
		pods:       map[string][3]string{"sb1": {"prod", "web", "uid-1"}},
		containers: map[string][2]string{cid: {"sb1", "app"}},
	}
	r := newFastResolver(l)
	r.cgroup = errCgroup
	ps := fakePIDSource{rootPID: 0x99}
	r.pidSrc = ps
	// 首次刷新前索引里没有该 cgroup；Rebuild 后补全（模拟新容器目录出现）。
	paths := &fakePathSource{paths: map[uint64]string{}}
	paths.rebuild = func() {
		paths.paths[0x99] = "/kubepods.slice/kubepods-poduid-1.slice/cri-containerd-" + cid + ".scope"
	}
	r.pathSrc = paths

	// 首次 miss → 自动刷新（Rebuild + CRI 全量）→ 同一次 Lookup 内补全命中。
	if got := r.Labels(rootPID); got == nil {
		t.Fatal("刷新补全后应命中标签")
	}
	if paths.builds == 0 {
		t.Fatal("路径索引 miss 应触发 Rebuild")
	}

	// 限速窗口内另一个未知 cgroup：miss 且不重复 Rebuild（防惊群）。
	r.RefreshAfter = time.Hour
	ps[2] = 0x777
	before := paths.builds
	if got := r.Labels(2); got != nil {
		t.Fatalf("未知 cgroup 应未解析: %v", got)
	}
	if paths.builds != before {
		t.Fatalf("限速窗口内不应重复 Rebuild: %d → %d", before, paths.builds)
	}
}

// TestResolverBPFIndexDirectFallback 断言：pid 不在 BPF 记录器里（启动后
// 尚未切出 CPU）时回退直接读 /proc（宿主拓扑旧行为不受影响）。
func TestResolverBPFIndexDirectFallback(t *testing.T) {
	l := &fakeLister{
		pods:       map[string][3]string{"sb1": {"prod", "web", "uid"}},
		containers: map[string][2]string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {"sb1", "app"}},
	}
	r := newFastResolver(l)
	r.cgroup = fakeCgroup
	r.pidSrc = fakePIDSource{} // 空记录器
	r.pathSrc = &fakePathSource{paths: map[uint64]string{}}

	if got := r.Labels(pidContainer); got == nil {
		t.Fatal("BPF miss 应回退直接读 /proc 并命中")
	}
	if st := r.Status(); st["pid_source"] != "bpf-cgroup-id" {
		t.Fatalf("pid_source = %v", st["pid_source"])
	}
}

// TestResolverProcDirectStatus 无 BPF 索引时 pid_source 如实为 proc-direct。
func TestResolverProcDirectStatus(t *testing.T) {
	r := newFastResolver(&fakeLister{})
	if st := r.Status(); st["pid_source"] != "proc-direct" {
		t.Fatalf("pid_source = %v, want proc-direct", st["pid_source"])
	}
}
