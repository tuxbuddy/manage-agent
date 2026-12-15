package containerattr

import (
	"os"
	"path/filepath"
	"testing"
)

const (
	testID   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testID2  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testUID  = "632ae3d4-d7f5-4fb0-8a4f-ded92e4b3a71"
	testUIDU = "632ae3d4_d7f5_4fb0_8a4f_ded92e4b3a71"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// TestParseAttribution_AlignWithIssue69：systemd v2 / cgroupfs v1 / docker
// 形态逐字对齐 #69 语义；非容器路径拒绝。
func TestParseAttribution_AlignWithIssue69(t *testing.T) {
	rel := "kubepods.slice/kubepods-burstable-pod" + testUIDU +
		".slice/cri-containerd-" + testID + ".scope"
	a, ok := ParseAttribution(rel)
	if !ok || a.ContainerID != testID || a.PodUID != testUID ||
		a.QoS != "burstable" || a.Runtime != "containerd" {
		t.Fatalf("systemd scope 归属 = %+v ok=%v", a, ok)
	}
	a, ok = ParseAttribution("kubepods/besteffort/pod" + testUID + "/" + testID2)
	if !ok || a.ContainerID != testID2 || a.PodUID != testUID ||
		a.QoS != "besteffort" || a.Runtime != "" {
		t.Fatalf("v1 cgroupfs 归属 = %+v ok=%v", a, ok)
	}
	a, ok = ParseAttribution("docker/" + testID2)
	if !ok || a.ContainerID != testID2 || a.Runtime != "docker" {
		t.Fatalf("docker 归属 = %+v ok=%v", a, ok)
	}
	for _, bad := range []string{"", "/", "system.slice/sshd.service",
		"misc/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"} {
		if a, ok := ParseAttribution(bad); ok {
			t.Errorf("非容器路径 %q 不应归属: %+v", bad, a)
		}
	}
}

// TestTagsOf_AlignWithIssue69：标签集合逐字对齐 #69（缺字段省略，
// 不伪造 container_name/hostname/namespace）。
func TestTagsOf_AlignWithIssue69(t *testing.T) {
	tags := TagsOf(Attribution{
		ContainerID: testID, PodUID: testUID, QoS: "burstable", Runtime: "containerd",
	})
	want := map[string]string{
		"container_id":      testID,
		"pod_uid":           testUID,
		"container_qos":     "burstable",
		"container_runtime": "containerd",
	}
	if len(tags) != len(want) {
		t.Fatalf("tags = %v, want %v", tags, want)
	}
	for k, v := range want {
		if tags[k] != v {
			t.Errorf("tag %s = %q, want %q", k, tags[k], v)
		}
	}
	if _, exists := tags["container_name"]; exists {
		t.Errorf("container_name must stay absent without CRI metadata")
	}
	// 每次返回新 map：调用方修改不污染后续。
	tags["container_id"] = "mutated"
	if TagsOf(Attribution{ContainerID: testID})["container_id"] != testID {
		t.Errorf("TagsOf must return a fresh map")
	}
}

// TestScan_V2AndV1Merge：v2 单根与 v1 cpu/memory 双树按 rel 合并；
// 有界扫描截断显式；结果按 rel 稳定排序。
func TestScan_V2AndV1Merge(t *testing.T) {
	v2 := t.TempDir()
	writeFile(t, filepath.Join(v2, "cgroup.controllers"), "cpu memory io pids\n")
	d2 := filepath.Join(v2, "kubepods.slice",
		"kubepods-burstable-pod"+testUIDU+".slice",
		"cri-containerd-"+testID+".scope")
	writeFile(t, filepath.Join(d2, "cgroup.procs"), "1234\n")
	entries, truncated := Scan(v2, 0, 0)
	if truncated || len(entries) != 1 {
		t.Fatalf("v2 scan entries=%d truncated=%v", len(entries), truncated)
	}
	if entries[0].Attr.ContainerID != testID || entries[0].Dir(KindUnified) != d2 ||
		entries[0].ProcDir != d2 {
		t.Fatalf("v2 entry = %+v", entries[0])
	}

	v1 := t.TempDir()
	rel := filepath.Join("kubepods", "besteffort", "pod"+testUID, testID2)
	cpuDir := filepath.Join(v1, "cpu,cpuacct", rel)
	memDir := filepath.Join(v1, "memory", rel)
	writeFile(t, filepath.Join(cpuDir, "cgroup.procs"), "55\n")
	writeFile(t, filepath.Join(memDir, "memory.stat"), "anon 1\n")
	entries, truncated = Scan(v1, 0, 0)
	if truncated || len(entries) != 1 {
		t.Fatalf("v1 scan entries=%d truncated=%v", len(entries), truncated)
	}
	e := entries[0]
	if e.Attr.ContainerID != testID2 || e.Dir(KindCPU) != cpuDir ||
		e.Dir(KindMemory) != memDir || e.ProcDir != cpuDir {
		t.Fatalf("v1 entry = %+v", e)
	}

	// MaxGroups 触顶：根目录预算被根节点消耗完 → 不进入容器目录。
	entries, truncated = Scan(v2, 1, 0)
	if !truncated || len(entries) != 0 {
		t.Fatalf("truncated scan entries=%d truncated=%v", len(entries), truncated)
	}
}

// TestFirstPID_Bounded：直读 cgroup.procs、子目录回落、深度超限/空文件。
func TestFirstPID_Bounded(t *testing.T) {
	top := t.TempDir()
	writeFile(t, filepath.Join(top, "cgroup.procs"), "1234\n5678\n")
	if pid, ok := FirstPID(top, 0); !ok || pid != 1234 {
		t.Fatalf("FirstPID = %d, %v", pid, ok)
	}
	nested := t.TempDir()
	writeFile(t, filepath.Join(nested, "cgroup.procs"), "")
	writeFile(t, filepath.Join(nested, "child", "cgroup.procs"), "42\n")
	if pid, ok := FirstPID(nested, 0); !ok || pid != 42 {
		t.Fatalf("nested FirstPID = %d, %v", pid, ok)
	}
	deep := t.TempDir()
	writeFile(t, filepath.Join(deep, "a", "b", "c", "d", "cgroup.procs"), "7\n")
	if _, ok := FirstPID(deep, 0); ok {
		t.Fatal("超 maxProcDepth 不应找到 pid")
	}
}
