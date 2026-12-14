package cgroup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeCpuStat 写一份 cpu.stat fixture（extra=true 时附带 v2 独有的
// usage_usec / nr_bursts 等行，模拟真实 v2 文件形态）。
func writeCpuStat(t *testing.T, dir string, periods, throttled, usec uint64, extra bool) {
	t.Helper()
	var b strings.Builder
	if extra {
		fmt.Fprintf(&b, "usage_usec %d\n", usec*3)
	}
	fmt.Fprintf(&b, "nr_periods %d\n", periods)
	fmt.Fprintf(&b, "nr_throttled %d\n", throttled)
	fmt.Fprintf(&b, "throttled_usec %d\n", usec)
	if extra {
		fmt.Fprintf(&b, "nr_bursts 0\nburst_usec 0\n")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cpu.stat"), []byte(b.String()), 0o644); err != nil {
		t.Fatalf("write cpu.stat: %v", err)
	}
}

// TestParseCpuStat：v1/v2 同一解析口径——三键齐备才有效；缺键 / 异常行
// 判无效（与 system-monitor parse_cpu_stat 同语义）。
func TestParseCpuStat(t *testing.T) {
	cases := []struct {
		name string
		text string
		ok   bool
		want CpuStat
	}{
		{"v1 三键", "nr_periods 100\nnr_throttled 5\nthrottled_usec 2000\n", true,
			CpuStat{NrPeriods: 100, NrThrottled: 5, ThrottledUSec: 2000}},
		{"v2 含 usage_usec", "usage_usec 9999\nnr_periods 100\nnr_throttled 5\nthrottled_usec 2000\nnr_bursts 0\n",
			true, CpuStat{NrPeriods: 100, NrThrottled: 5, ThrottledUSec: 2000}},
		{"缺 nr_throttled", "nr_periods 100\nthrottled_usec 2000\n", false, CpuStat{}},
		{"空文件", "", false, CpuStat{}},
		{"数值异常行忽略", "nr_periods abc\nnr_throttled 2\nthrottled_usec 3\n", false, CpuStat{}},
		{"多余空白", "  nr_periods   7  \n\tnr_throttled\t8\nthrottled_usec 9\n", true,
			CpuStat{NrPeriods: 7, NrThrottled: 8, ThrottledUSec: 9}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := ParseCpuStat(c.text)
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v (got %+v)", ok, c.ok, got)
			}
			if ok && got != c.want {
				t.Fatalf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

// TestDetectRoots：v2 统一层优先；无 controllers 文件时回退 v1 两种挂载名；
// 都不存在 → 空（源不可用，由调用方显式 unsupported）。
func TestDetectRoots(t *testing.T) {
	base := t.TempDir()
	if roots := detectRoots(base); len(roots) != 0 {
		t.Fatalf("空目录应无根, got %+v", roots)
	}
	// v1：cpu,cpuacct 挂载名
	v1 := filepath.Join(base, "cpu,cpuacct")
	if err := os.MkdirAll(v1, 0o755); err != nil {
		t.Fatal(err)
	}
	roots := detectRoots(base)
	if len(roots) != 1 || roots[0].version != "v1" || roots[0].path != v1 {
		t.Fatalf("v1 根发现失败: %+v", roots)
	}
	// v2 出现后优先（controllers 文件存在即整树按 v2 解释）。
	if err := os.WriteFile(filepath.Join(base, "cgroup.controllers"), []byte("cpu memory\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	roots = detectRoots(base)
	if len(roots) != 1 || roots[0].version != "v2" || roots[0].path != base {
		t.Fatalf("v2 根发现失败: %+v", roots)
	}
}

// TestCollectV2Delta：首跑建基线；第二轮按窗口增量判节流，产出
// cgroup/container 维度与 rate（判据1），容器 ID 从路径提取。
func TestCollectV2Delta(t *testing.T) {
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "cgroup.controllers"), []byte("cpu\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const cid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cgDir := filepath.Join(base, "kubepods", "burstable", "pod123", cid)
	writeCpuStat(t, cgDir, 100, 10, 5000, true)
	// 无节流的兄弟组（不应产出）。
	writeCpuStat(t, filepath.Join(base, "system.slice", "ssh.service"), 100, 0, 0, true)

	c := New(Options{BaseDir: base})
	first := c.Collect()
	if !first.Available || !first.Baseline || len(first.Groups) != 0 {
		t.Fatalf("首跑应只建基线: %+v", first)
	}

	// 第二轮：pod 组 100→200 周期、10→35 节流（Δ=25/100=25%）；ssh 组无节流。
	writeCpuStat(t, cgDir, 200, 35, 15000, true)
	writeCpuStat(t, filepath.Join(base, "system.slice", "ssh.service"), 200, 0, 0, true)
	second := c.Collect()
	if !second.Available || second.Baseline {
		t.Fatalf("第二轮应为增量轮: %+v", second)
	}
	if len(second.Groups) != 1 {
		t.Fatalf("节流组数 = %d, want 1: %+v", len(second.Groups), second.Groups)
	}
	g := second.Groups[0]
	if g.Path != cgDir || g.Version != "v2" || g.ContainerID != cid {
		t.Fatalf("维度不符: %+v", g)
	}
	if g.DeltaPeriods != 100 || g.DeltaThrottled != 25 || g.DeltaThrottledUS != 10000 {
		t.Fatalf("增量不符: %+v", g)
	}
	if g.RatePercent < 24.9 || g.RatePercent > 25.1 {
		t.Fatalf("rate = %v, want 25", g.RatePercent)
	}
}

// TestCollectV1Mount：v1 挂载点（cpu,cpuacct）同样可发现与产出。
func TestCollectV1Mount(t *testing.T) {
	base := t.TempDir()
	v1 := filepath.Join(base, "cpu,cpuacct")
	writeCpuStat(t, v1, 50, 5, 1000, false)
	c := New(Options{BaseDir: base})
	if r := c.Collect(); !r.Available || !r.Baseline {
		t.Fatalf("v1 首跑: %+v", r)
	}
	writeCpuStat(t, v1, 150, 25, 4000, false)
	r := c.Collect()
	if len(r.Groups) != 1 || r.Groups[0].Version != "v1" {
		t.Fatalf("v1 增量轮: %+v", r)
	}
	// 20/100 = 20%
	if r.Groups[0].RatePercent < 19.9 || r.Groups[0].RatePercent > 20.1 {
		t.Fatalf("rate = %v, want 20", r.Groups[0].RatePercent)
	}
}

// TestCollectNoThrottleSilent：窗口内零节流 → 无产出（不是事件）。
func TestCollectNoThrottleSilent(t *testing.T) {
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "cgroup.controllers"), []byte("cpu\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "g1")
	writeCpuStat(t, dir, 10, 1, 100, false)
	c := New(Options{BaseDir: base})
	c.Collect()
	writeCpuStat(t, dir, 20, 1, 100, false) // nr_throttled 不变
	r := c.Collect()
	if len(r.Groups) != 0 {
		t.Fatalf("无节流不应产出: %+v", r.Groups)
	}
}

// TestCollectTopKTruncation：节流组数超 TopK 时按 Δnr_throttled 降序截断
// （判据3：Top-N 条数上限可验证）。
func TestCollectTopKTruncation(t *testing.T) {
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "cgroup.controllers"), []byte("cpu\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const n = 10
	dirs := make([]string, n)
	for i := 0; i < n; i++ {
		dirs[i] = filepath.Join(base, fmt.Sprintf("g%02d", i))
		writeCpuStat(t, dirs[i], 100, 0, 0, false)
	}
	c := New(Options{BaseDir: base, TopK: 3})
	c.Collect()
	for i, d := range dirs {
		// 节流增量与序号正相关：g00 最小、g09 最大。
		writeCpuStat(t, d, 100, uint64(i+1), 100, false)
	}
	r := c.Collect()
	if len(r.Groups) != 3 {
		t.Fatalf("截断后条数 = %d, want 3", len(r.Groups))
	}
	// 降序：最大的三个（g09/g08/g07）。
	for i, want := range []string{"g09", "g08", "g07"} {
		if !strings.HasSuffix(r.Groups[i].Path, want) {
			t.Fatalf("第 %d 名 = %s, want *%s（全序 %+v）",
				i, r.Groups[i].Path, want, r.Groups)
		}
	}
}

// TestCollectScanCap：MaxGroups 触顶 → Truncated 标注（有界扫描，防目录爆炸）。
func TestCollectScanCap(t *testing.T) {
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "cgroup.controllers"), []byte("cpu\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		writeCpuStat(t, filepath.Join(base, fmt.Sprintf("g%d", i)), 1, 0, 0, false)
	}
	c := New(Options{BaseDir: base, MaxGroups: 2})
	r := c.Collect()
	if !r.Truncated {
		t.Fatalf("触达扫描上限应标注 Truncated: %+v", r)
	}
	if r.Scanned > 2 {
		t.Fatalf("扫描数 %d 超上限 2", r.Scanned)
	}
}

// TestCollectSourceUnavailable：v1/v2 均不可发现 → Available=false + reason
// （不伪造能力，由证据面转 unsupported）。
func TestCollectSourceUnavailable(t *testing.T) {
	c := New(Options{BaseDir: t.TempDir()})
	r := c.Collect()
	if r.Available || r.Reason == "" {
		t.Fatalf("源不可用应带 reason: %+v", r)
	}
}

// TestCollectCounterReset：计数器回绕/重置（cur < prev）按 0 增量处理，
// 不产生下溢假值、不产出事件。
func TestCollectCounterReset(t *testing.T) {
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, "cgroup.controllers"), []byte("cpu\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "g1")
	writeCpuStat(t, dir, 1000, 100, 5000, false)
	c := New(Options{BaseDir: base})
	c.Collect()
	writeCpuStat(t, dir, 5, 2, 100, false) // 重置
	r := c.Collect()
	if len(r.Groups) != 0 {
		t.Fatalf("计数器重置不应产出: %+v", r.Groups)
	}
}

// TestContainerIDFromPath：64 位运行时 ID 提取；pod uid（带连字符）与
// 普通路径不误配。
func TestContainerIDFromPath(t *testing.T) {
	const cid = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	cases := []struct{ path, want string }{
		{"/kubepods/burstable/pod" + cid[:32] + "-" + cid[:32] + "/" + cid, cid},
		{"/system.slice/docker-" + cid + ".scope", cid},
		{"/user.slice/user-1000.slice", ""},
		{"/", ""},
	}
	for _, c := range cases {
		if got := containerIDFromPath(c.path); got != c.want {
			t.Fatalf("containerIDFromPath(%q) = %q, want %q", c.path, got, c.want)
		}
	}
}
