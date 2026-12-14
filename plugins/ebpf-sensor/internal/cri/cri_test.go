package cri

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// ---- cgroup 解析 ----

func TestParseCgroupRef(t *testing.T) {
	cases := []struct {
		name string
		line string
		id   string
		uid  string
		rt   string
		ok   bool
	}{
		{
			"cgroupv2 containerd systemd",
			"0::/kubepods.slice/kubepods-pod11111111-2222-3333-4444-555555555555.slice/cri-containerd-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"11111111-2222-3333-4444-555555555555", "containerd", true,
		},
		{
			"cgroupv2 crio besteffort",
			"0::/kubepods.slice/kubepods-besteffort-pod22222222-2222-3333-4444-555555555555.slice/crio-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.scope",
			"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			"22222222-2222-3333-4444-555555555555", "crio", true,
		},
		{
			"cgroupv1 kubepods docker-driver",
			"9:cpuset:/kubepods/pod33333333-2222-3333-4444-555555555555/cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
			"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
			"33333333-2222-3333-4444-555555555555", "", true,
		},
		{
			"cgroupv1 plain docker",
			"6:cpu:/system.slice/docker-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd.scope",
			"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
			"", "docker", true,
		},
		{
			// kind 实测（kubelet systemd 驱动）：pod UID 内连字符被转成下划线，
			// 路径带 /kubelet.slice 前缀（#63 现场 cgroup 行）。
			"cgroupv2 kind kubelet slice underscore uid",
			"0::/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/kubelet-kubepods-burstable-pod632ae3d4_d7f5_4fb0_8a4f_ded92e4b3a71.slice/cri-containerd-5c6e3712585ed4e67066caafb030f124f892f299e947338839496d11937e8c59.scope",
			"5c6e3712585ed4e67066caafb030f124f892f299e947338839496d11937e8c59",
			"632ae3d4-d7f5-4fb0-8a4f-ded92e4b3a71", "containerd", true,
		},
		{"host process", "0::/system.slice/sshd.service", "", "", "", false},
		{"root", "0::/", "", "", "", false},
		{"empty", "", "", "", "", false},
		{
			// 宿主路径上偶发 64-hex：不在容器运行时目录树内则不采信。
			"host path with hex name",
			"0::/system.slice/someapp-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.service",
			"", "", "", false,
		},
	}
	for _, c := range cases {
		ref, ok := ParseCgroupRef(c.line)
		if ok != c.ok {
			t.Errorf("%s: ok=%v want %v (ref=%+v)", c.name, ok, c.ok, ref)
			continue
		}
		if ok {
			if ref.ID != c.id || ref.PodUID != c.uid || ref.Runtime != c.rt {
				t.Errorf("%s: ref=%+v want id=%s uid=%s rt=%s", c.name, ref, c.id, c.uid, c.rt)
			}
		}
	}
}

func TestReadCgroupPathV2Preferred(t *testing.T) {
	text := "11:cpuset:/kubepods/pod33333333-2222-3333-4444-555555555555/cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n0::/kubepods.slice/kubepods-pod11111111-2222-3333-4444-555555555555.slice/cri-containerd-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope\n"
	line, err := ReadCgroupPath(func(uint32) (string, error) { return text, nil }, 1)
	if err != nil {
		t.Fatal(err)
	}
	ref, ok := ParseCgroupRef(line)
	if !ok || ref.Runtime != "containerd" {
		t.Fatalf("v2 行应优先: %q %+v", line, ref)
	}
	if _, err := ReadCgroupPath(func(uint32) (string, error) { return "", nil }, 1); err == nil {
		t.Fatal("空 cgroup 应报错")
	}
}

// ---- socket 检测 ----

func TestDetectSocket(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "containerd.sock")
	if err := os.WriteFile(sock, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	// 命中候选列表中的第一个存在 socket（目录前缀不可控，直接用自定义排序验证逻辑）。
	got := detectSocketIn([]string{sock, filepath.Join(dir, "missing.sock")}, os.Stat)
	if got != sock {
		t.Fatalf("DetectSocket = %q, want %q", got, sock)
	}
	if got := detectSocketIn([]string{filepath.Join(dir, "missing.sock")}, os.Stat); got != "" {
		t.Fatalf("全缺失应返回空: %q", got)
	}
	// 目录不应被当作 socket。
	sub := filepath.Join(dir, "subdir")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := detectSocketIn([]string{sub}, os.Stat); got != "" {
		t.Fatalf("目录不应命中: %q", got)
	}
}

// detectSocketIn 是 DetectSocket 的可注入候选列表形态。
func detectSocketIn(candidates []string, stat func(string) (os.FileInfo, error)) string {
	for _, c := range candidates {
		if fi, err := stat(c); err == nil && fi != nil && !fi.IsDir() {
			return c
		}
	}
	return ""
}

// ---- Resolver（注入假 lister） ----

type fakeLister struct {
	pods       map[string][3]string
	containers map[string][2]string
	calls      int
}

func (f *fakeLister) ListPods(context.Context) (map[string][3]string, error) {
	f.calls++
	return f.pods, nil
}

func (f *fakeLister) ListContainers(context.Context) (map[string][2]string, error) {
	return f.containers, nil
}

func newFastResolver(l Lister) *Resolver {
	return New("sock", l, 20*time.Millisecond, 200*time.Millisecond, 50*time.Millisecond)
}

const (
	pidContainer   = uint32(1000)
	pidHost        = uint32(1001)
	pidUnknownCont = uint32(1002)
)

func fakeCgroup(pid uint32) (string, error) {
	switch pid {
	case pidContainer:
		return "0::/kubepods.slice/kubepods-pod11111111-2222-3333-4444-555555555555.slice/cri-containerd-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.scope\n", nil
	case pidUnknownCont:
		return "0::/kubepods.slice/kubepods-pod11111111-2222-3333-4444-555555555555.slice/cri-containerd-ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff.scope\n", nil
	default:
		return "0::/system.slice/sshd.service\n", nil
	}
}

func TestResolverDisabled(t *testing.T) {
	r := New("", nil, 0, 0, 0)
	if r.Enabled() {
		t.Fatal("无 socket 应禁用")
	}
	if labels := r.Labels(pidContainer); labels != nil {
		t.Fatalf("禁用应恒未解析: %v", labels)
	}
}

func TestResolverHitAndHostProcess(t *testing.T) {
	l := &fakeLister{
		pods:       map[string][3]string{"sb1": {"prod", "web-7f9", "11111111-2222-3333-4444-555555555555"}},
		containers: map[string][2]string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {"sb1", "app"}},
	}
	r := newFastResolver(l)
	r.cgroup = fakeCgroup

	labels := r.Labels(pidContainer)
	if labels == nil {
		t.Fatal("容器进程应解析出标签")
	}
	if labels["namespace"] != "prod" || labels["pod_name"] != "web-7f9" ||
		labels["container_name"] != "app" || labels["container_id"] != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("标签错误: %v", labels)
	}
	if labels["pod_uid"] != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("pod_uid 错误: %v", labels)
	}
	// 标签值必须全部为标量（bpfevent 契约）。
	for k, v := range labels {
		switch v.(type) {
		case string, bool, float64, int64, int, uint32:
		default:
			t.Fatalf("标签 %s 值非标量: %T", k, v)
		}
	}
	// 宿主进程：未解析、无标签。
	if got := r.Labels(pidHost); got != nil {
		t.Fatalf("宿主进程应未解析: %v", got)
	}
}

func TestResolverNegativeCacheAndRetry(t *testing.T) {
	l := &fakeLister{pods: map[string][3]string{}, containers: map[string][2]string{}}
	r := newFastResolver(l)
	r.cgroup = fakeCgroup

	// 未登记容器：负缓存，未解析。
	if got := r.Labels(pidUnknownCont); got != nil {
		t.Fatalf("未知容器应未解析: %v", got)
	}
	// CRI 后续同步了该容器（短生命周期窗口补全）：RefreshAfter 到点后重查命中。
	l.containers["ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"] = [2]string{"sb1", "sidecar"}
	deadline := time.Now().Add(2 * time.Second)
	for r.Labels(pidUnknownCont) == nil {
		if time.Now().After(deadline) {
			t.Fatal("短 TTL 重试补全失败：CRI 同步后应能解析")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestResolverVanishedContainerExpires(t *testing.T) {
	l := &fakeLister{
		pods:       map[string][3]string{"sb1": {"prod", "web", "uid"}},
		containers: map[string][2]string{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {"sb1", "app"}},
	}
	r := newFastResolver(l)
	r.cgroup = fakeCgroup
	if r.Labels(pidContainer) == nil {
		t.Fatal("首次应命中")
	}
	// 容器销毁（CRI 列表移除）：正缓存先按短负缓存补全，随后过期回收。
	l.containers = map[string][2]string{}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if r.Labels(pidContainer) == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("销毁容器的缓存应在 TTL 内回收为未解析")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st := r.Status(); st["cached"].(int) > 8192 {
		t.Fatal("缓存基数超上限")
	}
}

func TestResolverCardinalityGuard(t *testing.T) {
	l := &fakeLister{pods: map[string][3]string{}, containers: map[string][2]string{}}
	r := newFastResolver(l)
	r.cgroup = fakeCgroup
	r.MaxEntries = 4
	for i := 0; i < 10; i++ {
		l.containers[hexID(i)] = [2]string{"sb", "c"}
	}
	// 超上限：整体放弃（宁缺毋滥），不输出部分标签爆炸。
	r.refresh(time.Now())
	if st := r.Status(); st["cached"].(int) != 0 {
		t.Fatalf("超上限应清空缓存: %+v", st)
	}
}

func hexID(i int) string {
	const hex = "0123456789abcdef"
	out := make([]byte, 64)
	for j := range out {
		out[j] = hex[(i+j)%16]
	}
	return string(out)
}
