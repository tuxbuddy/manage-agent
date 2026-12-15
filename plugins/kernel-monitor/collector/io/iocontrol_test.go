package io

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
)

// writeFixture 在 dir 下写文件（创建父目录）。
func writeFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// newIOTaskWithRoot 构造指向夹具根的 IOTask。设备号解析根同样指到夹具内
// 的缺席目录，让 resolveDevice 确定性回落 MAJ:MIN——不覆写时 Linux 测试
// 主机（CI runner）上 8:0 会经真实 /sys/dev/block 解析成 sda，期望键失配。
func newIOTaskWithRoot(t *testing.T, root string, topK, maxGroups int) *IOTask {
	t.Helper()
	cfg := &config.AppConfig{}
	cfg.IO.TopK = topK
	cfg.IO.MaxGroups = maxGroups
	task := NewIOTask(cfg)
	task.Root = root
	task.SysDevRoot = filepath.Join(root, "absent-sys-dev-block")
	return task
}

const (
	rootIOStat  = "8:0 rbytes=1048576 wbytes=2097152 rios=1024 wios=2048 dbytes=100 dios=5\n"
	rootIOMax   = "8:0 rbps=16777216 wbps=max riops=500 wiops=max\n"
	rootIOQoS   = "ctrl enable=1 target=50000000 grp=cost.model\nrpct=0.000 rlat=70000 wpct=0.000 wlat=70000 min=10000 max=4000000\n"
	rootIOModel = "ctrl none\n8:0 rbps=16777216 wbps=16777216 riops=2000 wiops=2000\n"
	leafIOStat  = "8:16 rbytes=4096 wbytes=8192 rios=4 wios=8 dbytes=0 dios=0\n"
	leafIOMax   = "8:16 rbps=max wbps=max riops=max wiops=max\n"
)

// buildIOTree 构造真实形态的 cgroup io 夹具树：
// 根带 io.max/io.stat/io.cost.qos/io.cost.model；一个容器 cgroup 带
// io.stat + 全 max（不限速）的 io.max。
func buildIOTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "io.stat"), rootIOStat)
	writeFixture(t, filepath.Join(root, "io.max"), rootIOMax)
	writeFixture(t, filepath.Join(root, "io.cost.qos"), rootIOQoS)
	writeFixture(t, filepath.Join(root, "io.cost.model"), rootIOModel)
	leaf := filepath.Join(root, "docker", "abc.scope")
	writeFixture(t, filepath.Join(leaf, "io.stat"), leafIOStat)
	writeFixture(t, filepath.Join(leaf, "io.max"), leafIOMax)
	return root
}

// collect 汇总一轮采集结果：key = 指标名|cgroup|device。
func collect(t *testing.T, task *IOTask) map[string]struct {
	cgroup string
	device string
	value  float64
} {
	t.Helper()
	metrics, err := task.Collect(1)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	out := map[string]struct {
		cgroup string
		device string
		value  float64
	}{}
	for _, m := range metrics {
		if m.StrValue != nil {
			t.Errorf("unexpected string metric %s", m.Name)
			continue
		}
		key := m.Name + "|" + m.Tags["cgroup"] + "|" + m.Tags["device"]
		out[key] = struct {
			cgroup string
			device string
			value  float64
		}{m.Tags["cgroup"], m.Tags["device"], *m.NumValue}
	}
	return out
}

func TestIOControl_CollectRootAndLeaf(t *testing.T) {
	task := newIOTaskWithRoot(t, buildIOTree(t), 16, 512)
	got := collect(t, task)

	// 根 cgroup：io.stat 6 字段（device 解析失败回落 MAJ:MIN）
	for _, f := range []string{"rbytes", "wbytes", "rios", "wios", "dbytes", "dios"} {
		if _, ok := got["kernel_monitor.io.stat."+f+"|/|8:0"]; !ok {
			t.Errorf("root stat %s missing, got %v", f, got)
		}
	}
	// io.max：max（不限速）键缺席，实际限速值保留
	if e, ok := got["kernel_monitor.io.max.rbps|/|8:0"]; !ok || e.value != 16777216 {
		t.Errorf("max.rbps = %+v, want 16777216", e)
	}
	if e, ok := got["kernel_monitor.io.max.riops|/|8:0"]; !ok || e.value != 500 {
		t.Errorf("max.riops = %+v, want 500", e)
	}
	if _, ok := got["kernel_monitor.io.max.wbps|/|8:0"]; ok {
		t.Errorf("wbps=max (不限速) 必须缺席，不得记 0")
	}
	// io.cost.qos：enable/target/min/max（rpct/rlat/wlat 不在本轮字段表）
	if e, ok := got["kernel_monitor.io.cost.qos.enable|/|"]; !ok || e.value != 1 {
		t.Errorf("qos.enable = %+v, want 1", e)
	}
	if e, ok := got["kernel_monitor.io.cost.qos.target_ns|/|"]; !ok || e.value != 50000000 {
		t.Errorf("qos.target_ns = %+v, want 50000000", e)
	}
	if e, ok := got["kernel_monitor.io.cost.qos.min_ns|/|"]; !ok || e.value != 10000 {
		t.Errorf("qos.min_ns = %+v, want 10000", e)
	}
	if e, ok := got["kernel_monitor.io.cost.qos.max_ns|/|"]; !ok || e.value != 4000000 {
		t.Errorf("qos.max_ns = %+v, want 4000000", e)
	}
	// io.cost.model：逐设备 4 键
	for _, f := range []string{"rbps", "wbps", "riops", "wiops"} {
		if _, ok := got["kernel_monitor.io.cost.model."+f+"|/|8:0"]; !ok {
			t.Errorf("root cost.model %s missing", f)
		}
	}
	// 容器 cgroup：stat 在、io.max 全 max → 无 max 样本（不伪造 0）
	if e, ok := got["kernel_monitor.io.stat.rios|/docker/abc.scope|8:16"]; !ok || e.value != 4 {
		t.Errorf("leaf stat rios = %+v, want 4", e)
	}
	if _, ok := got["kernel_monitor.io.max.rbps|/docker/abc.scope|8:16"]; ok {
		t.Errorf("leaf all-max io.max must produce no samples")
	}
}

// TestIOControl_DeviceResolution 覆盖设备号解析的两侧分支：夹具内模拟
// /sys/dev/block/<maj:min> → ../block/<name> 符号链接时解析出盘名，缺席时
// 回落 MAJ:MIN（两分支都不引入新标签维度）。
func TestIOControl_DeviceResolution(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "io.stat"), "8:0 rbytes=1048576 wbytes=2097152 rios=1024 wios=2048 dbytes=100 dios=5\n")
	// 模拟 /sys/dev/block/8:0 -> ../../block/nvme0n1（内核真实形态是相对链接）
	sysdev := filepath.Join(root, "sysdev")
	if err := os.MkdirAll(filepath.Join(root, "block"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.MkdirAll(sysdev, 0o755); err != nil {
		t.Fatalf("mkdir sysdev: %v", err)
	}
	if err := os.Symlink(filepath.Join("..", "block", "nvme0n1"), filepath.Join(sysdev, "8:0")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	cfg := &config.AppConfig{}
	cfg.IO.TopK = 16
	cfg.IO.MaxGroups = 512
	task := NewIOTask(cfg)
	task.Root = root
	task.SysDevRoot = sysdev
	got := collect(t, task)
	if e, ok := got["kernel_monitor.io.stat.rbytes|/|nvme0n1"]; !ok || e.value != 1048576 {
		t.Errorf("resolved device = %+v, want nvme0n1 rbytes 1048576", e)
	}

	// 回落分支：解析根指向缺席目录 → device 保留 MAJ:MIN
	task.SysDevRoot = filepath.Join(root, "absent-sys-dev-block")
	got = collect(t, task)
	if e, ok := got["kernel_monitor.io.stat.rbytes|/|8:0"]; !ok || e.value != 1048576 {
		t.Errorf("fallback device = %+v, want 8:0 rbytes 1048576", e)
	}
}

func TestIOControl_TopKBoundsCardinality(t *testing.T) {
	root := buildIOTree(t)
	// TopK=1：只发根（根恒在），容器 cgroup 被截断——cgroup 标签基数硬上限
	task := newIOTaskWithRoot(t, root, 1, 512)
	got := collect(t, task)
	seenCgroup := map[string]bool{}
	for key := range got {
		parts := strings.SplitN(key, "|", 3)
		seenCgroup[parts[1]] = true
	}
	if len(seenCgroup) != 1 || !seenCgroup["/"] {
		t.Errorf("TopK=1 should only emit root cgroup, got %v", seenCgroup)
	}
}

func TestIOControl_MaxGroupsBoundsScan(t *testing.T) {
	root := buildIOTree(t)
	// MaxGroups=1：只扫根目录，叶子不进扫描集
	task := newIOTaskWithRoot(t, root, 16, 1)
	got := collect(t, task)
	for key := range got {
		if strings.Contains(key, "docker") {
			t.Errorf("MaxGroups=1 must not reach leaf cgroup: %s", key)
		}
	}
}

func TestIOControl_UnsupportedWhenNoIOFiles(t *testing.T) {
	// 空 cgroup 树（无任何 io 控制面文件）→ 显式 unsupported，不伪造 0
	task := newIOTaskWithRoot(t, t.TempDir(), 16, 512)
	_, err := task.Collect(1)
	if err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Errorf("want unsupported error, got %v", err)
	}
}

func TestIOControl_UnsupportedWhenRootMissing(t *testing.T) {
	task := newIOTaskWithRoot(t, filepath.Join(t.TempDir(), "no-such-cgroup"), 16, 512)
	_, err := task.Collect(1)
	if err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Errorf("want unsupported error, got %v", err)
	}
}

func TestParseIOMax_SkipsMaxAndUnknown(t *testing.T) {
	got := ParseIOMax("8:0 rbps=max wbps=1000 riops=max wiops=200 other=9\n")
	fields := got["8:0"]
	if _, ok := fields["rbps"]; ok {
		t.Errorf("rbps=max must be skipped")
	}
	if fields["wbps"] != 1000 || fields["wiops"] != 200 {
		t.Errorf("parsed wrong: %+v", fields)
	}
	if _, ok := fields["other"]; ok {
		t.Errorf("unknown key must be skipped")
	}
}

func TestParseIOCostQoS_Disabled(t *testing.T) {
	got := ParseIOCostQoS("ctrl disable\n")
	if got == nil || got["enable"] != 0 {
		t.Errorf("ctrl disable should yield enable=0, got %v", got)
	}
}

func TestRelCgroupPath(t *testing.T) {
	if got := relCgroupPath("/sys/fs/cgroup", "/sys/fs/cgroup"); got != "/" {
		t.Errorf("root rel = %q, want /", got)
	}
	if got := relCgroupPath("/sys/fs/cgroup", "/sys/fs/cgroup/docker/x"); got != "/docker/x" {
		t.Errorf("rel = %q, want /docker/x", got)
	}
}
