package attrib

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
)

const (
	testID  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testUID = "632ae3d4_d7f5_4fb0_8a4f_ded92e4b3a71"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func scope(base, id string) string {
	return filepath.Join(base, "kubepods.slice",
		"kubepods-burstable-pod"+testUID+".slice",
		"cri-containerd-"+id+".scope")
}

// TestScan_DisabledZeroTouch 开关默认 false：即使 cgroup 根下有容器也
// 返回 nil（不读文件、不产容器行）。
func TestScan_DisabledZeroTouch(t *testing.T) {
	base := t.TempDir()
	write(t, filepath.Join(base, "cgroup.controllers"), "cpu memory io pids\n")
	write(t, filepath.Join(scope(base, testID), "memory.events"), "oom_kill 1\n")
	if got := Scan(&config.AppConfig{}, base); len(got) != 0 {
		t.Fatalf("disabled scan must return nil, got %d", len(got))
	}
	// 容器根不存在（发现失败）也只影响容器行：返回空不 panic。
	cfg := &config.AppConfig{}
	cfg.ContainerAttribution.Enabled = true
	if got := Scan(cfg, filepath.Join(t.TempDir(), "missing")); len(got) != 0 {
		t.Fatalf("missing base must return empty, got %d", len(got))
	}
}

// TestScan_TopKAndTags：TopK 截断基数上限；标签逐字对齐 #69；NetnsFile
// 按 cgroup.procs 找到 pid 读 /proc/<pid>/net/*。
func TestScan_TopKAndTags(t *testing.T) {
	base := t.TempDir()
	write(t, filepath.Join(base, "cgroup.controllers"), "cpu memory io pids\n")
	ids := []string{
		"1111111111111111111111111111111111111111111111111111111111111111",
		"2222222222222222222222222222222222222222222222222222222222222222",
		"3333333333333333333333333333333333333333333333333333333333333333",
	}
	for i, id := range ids {
		dir := scope(base, id)
		write(t, filepath.Join(dir, "cgroup.procs"), fmt.Sprintf("%d\n", 100+i))
	}
	cfg := &config.AppConfig{}
	cfg.ContainerAttribution.Enabled = true
	cfg.ContainerAttribution.TopK = 2
	cfg.ContainerAttribution.MaxGroups = 512
	cfg.ContainerAttribution.MaxDepth = 8
	got := Scan(cfg, base)
	if len(got) != 2 {
		t.Fatalf("TopK = %d, want 2", len(got))
	}
	tags := Tags(got[0].Attr)
	for k, want := range map[string]string{
		"container_id":      ids[0],
		"pod_uid":           "632ae3d4-d7f5-4fb0-8a4f-ded92e4b3a71",
		"container_qos":     "burstable",
		"container_runtime": "containerd",
	} {
		if tags[k] != want {
			t.Errorf("tag %s = %q, want %q", k, tags[k], want)
		}
	}

	procRoot := t.TempDir()
	write(t, filepath.Join(procRoot, "100", "net", "sockstat"), "TCP: inuse 3\n")
	raw, ok := NetnsFile(procRoot, got[0], "sockstat")
	if !ok || raw != "TCP: inuse 3\n" {
		t.Fatalf("NetnsFile = %q ok=%v", raw, ok)
	}
	if _, ok := NetnsFile(procRoot, got[0], "missing-netstat"); ok {
		t.Fatal("missing netns file must return false")
	}
}
