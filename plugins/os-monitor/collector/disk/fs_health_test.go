package disk

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/config"
)

// fixtureMountinfo 是真实形态的 /proc/self/mountinfo 夹具（含可选字段、
// ro 挂载、八进制转义挂载点、无 "-" 的坏行）。
const fixtureMountinfo = `22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw,errors=remount-ro
96 22 8:2 /boot /boot ro,noatime - ext4 /dev/sda2 ro
101 22 0:44 / /run rw,nosuid,nodev - tmpfs tmpfs rw
110 22 7:0 / /snap/core/123 ro - squashfs /dev/loop0 ro
118 22 259:2 / /data rw,relatime master:1 - xfs /dev/nvme0n1p2 rw,attr2
125 22 0:45 / /mnt/with\040space rw - ext4 /dev/sdb1 rw
130 22 0:46 / /proc rw - proc proc rw
140 22 8:3 / /old rw - ext4 /dev/sdc1 rw
bad line without separator
`

// fixtureStatfs 是夹具挂载点的 statfs 读数（真实量级；未登记的挂载点
// 模拟 statfs 失败，如 autofs 死挂载）。
var fixtureStatfs = map[string]FsStat{
	"/":               {Files: 655360, Ffree: 491520}, // 25% inode 使用率
	"/boot":           {Files: 65536, Ffree: 64000},   // 只读挂载
	"/data":           {Files: 33554432, Ffree: 0},    // inode 用尽（100%）
	"/mnt/with space": {Files: 0, Ffree: 0},           // 漏过滤伪 fs：f_files=0
}

// statfsFixture 按夹具表查询的 statfs 注入实现。
func statfsFixture(mp string) (FsStat, error) {
	st, ok := fixtureStatfs[mp]
	if !ok {
		return FsStat{}, fmt.Errorf("stale file handle")
	}
	return st, nil
}

// fsHealthCfg 构造 enabled=true 的 fs_health 配置（夹具口径）。
func fsHealthCfg() *config.AppConfig {
	cfg := &config.AppConfig{}
	cfg.Disk.FsHealth.Enabled = true
	cfg.Disk.FsHealth.Interval = 30
	cfg.Disk.FsHealth.MaxMounts = DefaultFsHealthMaxMounts
	return cfg
}

func fsHealthTs() time.Time { return time.Unix(1, 0) }

// TestParseMountinfo 验证 mountinfo 解析：挂载点/fstype/source/ro 标志、
// 八进制转义还原、坏行跳过。
func TestParseMountinfo(t *testing.T) {
	entries := ParseMountinfo(fixtureMountinfo)
	byMount := map[string]MountEntry{}
	for _, e := range entries {
		byMount[e.MountPoint] = e
	}

	// 9 行夹具：坏行跳过 → 8 条记录。
	if len(entries) != 8 {
		t.Fatalf("len(entries) = %d, want 8（坏行与空行跳过）", len(entries))
	}
	root, ok := byMount["/"]
	if !ok {
		t.Fatalf("root entry missing: %+v", byMount)
	}
	if root.Fstype != "ext4" || root.Source != "/dev/sda1" || root.ReadOnly {
		t.Errorf("root entry = %+v", root)
	}
	boot := byMount["/boot"]
	if !boot.ReadOnly {
		t.Errorf("/boot 应检出 ro 标志: %+v", boot)
	}
	if byMount["/snap/core/123"].Source != "/dev/loop0" {
		t.Errorf("loop 挂载 source = %q", byMount["/snap/core/123"].Source)
	}
	sp, ok := byMount["/mnt/with space"]
	if !ok || sp.Fstype != "ext4" {
		t.Errorf("八进制转义挂载点应还原为 %q: %+v", "/mnt/with space", sp)
	}
}

// TestParseMountinfo_ROToken 只认独立 ro 选项（不误伤 relatime/rowait 等）。
func TestParseMountinfo_ROToken(t *testing.T) {
	if isReadOnlyOpts("rw,relatime") || isReadOnlyOpts("rw") {
		t.Error("rw 挂载不应判为只读")
	}
	if !isReadOnlyOpts("ro") || !isReadOnlyOpts("ro,relatime") || !isReadOnlyOpts("rw,ro") {
		t.Error("含独立 ro token 应判为只读")
	}
	if isReadOnlyOpts("rw,rowait") {
		t.Error("rowait 不应误判为 ro")
	}
}

// TestParseMountinfo_ShortLines 空行/字段不足/无 "-" 的行一律跳过。
func TestParseMountinfo_ShortLines(t *testing.T) {
	for _, raw := range []string{
		"",
		"22 1 8:1 / / rw",
		"22 1 8:1 / / rw a b c d e -",
	} {
		if got := ParseMountinfo(raw); len(got) != 0 {
			t.Errorf("ParseMountinfo(%q) = %v, want 空", raw, got)
		}
	}
}

// TestBuildFsHealthMetrics_Inodes inode 指标口径与 df -i 一致：
// usage = (f_files-f_ffree)/f_files，free = f_ffree；只读挂载照发 inode 面；
// f_files=0 与 statfs 失败不伪造。
func TestBuildFsHealthMetrics_Inodes(t *testing.T) {
	entries := ParseMountinfo(fixtureMountinfo)
	metrics := BuildFsHealthMetrics(entries, statfsFixture, 64, fsHealthTs().UnixNano())

	got := map[string]map[string]float64{} // metric -> mountpoint -> value
	roTags := map[string]map[string]string{}
	for _, m := range metrics {
		if m.NumValue == nil {
			t.Fatalf("%s: NumValue nil", m.Name)
		}
		mp := m.Tags["mountpoint"]
		if got[m.Name] == nil {
			got[m.Name] = map[string]float64{}
		}
		got[m.Name][mp] = *m.NumValue
		if m.Name == MetricFsReadonly {
			roTags[mp] = m.Tags
		}
	}

	if u := got[MetricDiskInodeUsage]["/"]; u != 25.0 {
		t.Errorf("disk_inode_usage(/) = %v, want 25（df -i 口径）", u)
	}
	if f := got[MetricDiskInodeFree]["/"]; f != 491520 {
		t.Errorf("disk_inode_free(/) = %v, want 491520", f)
	}
	if ro := got[MetricFsReadonly]["/boot"]; ro != 1 {
		t.Errorf("fs_readonly(/boot) = %v, want 1（mountinfo ro 检出）", ro)
	}
	if f := got[MetricDiskInodeFree]["/boot"]; f != 64000 {
		t.Errorf("只读挂载 inode 面照常: free = %v, want 64000", f)
	}
	if u := got[MetricDiskInodeUsage]["/data"]; u != 100 {
		t.Errorf("inode 用尽应为 100%%，got %v", u)
	}
	if ro := got[MetricFsReadonly]["/"]; ro != 0 {
		t.Errorf("fs_readonly(/) = %v, want 0", ro)
	}
	// 标签 fstype 在册（有界标签 mountpoint/fstype）。
	if tags := roTags["/boot"]; tags["fstype"] != "ext4" {
		t.Errorf("fstype 标签 = %q, want ext4", tags["fstype"])
	}
	// 漏过滤伪 fs（f_files=0）：不除零不伪造——只有 fs_readonly。
	if _, ok := got[MetricDiskInodeUsage]["/mnt/with space"]; ok {
		t.Error("f_files=0 不应产出 inode_usage")
	}
	if _, ok := got[MetricDiskInodeFree]["/mnt/with space"]; ok {
		t.Error("f_files=0 不应产出 inode_free")
	}
	if ro := got[MetricFsReadonly]["/mnt/with space"]; ro != 0 {
		t.Errorf("fs_readonly(/mnt/with space) = %v, want 0", ro)
	}
	// statfs 失败（/old、/proc 未登记夹具）：只缺 inode 面，只读状态照常。
	for _, mp := range []string{"/old", "/proc"} {
		if _, ok := got[MetricDiskInodeFree][mp]; ok {
			t.Errorf("statfs 失败的 %s 不应产出 inode_free", mp)
		}
		if ro := got[MetricFsReadonly][mp]; ro != 0 {
			t.Errorf("fs_readonly(%s) = %v, want 0（不依赖 statfs）", mp, ro)
		}
	}
	// 伪 fs 口径过滤（与 df.go 一致）：loop 源与 tmpfs 零指标。
	for _, mp := range []string{"/snap/core/123", "/run"} {
		for _, name := range []string{MetricFsReadonly, MetricDiskInodeFree, MetricDiskInodeUsage} {
			if _, ok := got[name][mp]; ok {
				t.Errorf("%s(%s) 应被伪 fs 口径过滤", name, mp)
			}
		}
	}
}

// TestBuildFsHealthMetrics_Cap 单轮挂载点上限：截断如实计数。
func TestBuildFsHealthMetrics_Cap(t *testing.T) {
	entries := ParseMountinfo(fixtureMountinfo)
	// 8 条记录中 /run(tmpfs) 与 /snap(/dev/loop0) 被伪 fs 口径过滤，
	// 候选 6 条；上限 3 → 截断 3。
	metrics := BuildFsHealthMetrics(entries, statfsFixture, 3, 1)
	var truncated float64
	readonlyCount := 0
	hasTruncMetric := false
	for _, m := range metrics {
		if m.Name == MetricFsMountsTruncated {
			hasTruncMetric = true
			truncated = *m.NumValue
		}
		if m.Name == MetricFsReadonly {
			readonlyCount++
		}
	}
	if !hasTruncMetric {
		t.Fatal("截断时应产出 fs_mounts_truncated")
	}
	if truncated != 3 {
		t.Errorf("fs_mounts_truncated = %v, want 3", truncated)
	}
	if readonlyCount != 3 {
		t.Errorf("fs_readonly 条数 = %d, want 3（上限截断）", readonlyCount)
	}
}

// TestBuildFsHealthMetrics_NoTruncationNoMetric 未截断时不产出截断指标
//（不造 0 序列）。
func TestBuildFsHealthMetrics_NoTruncationNoMetric(t *testing.T) {
	entries := ParseMountinfo(fixtureMountinfo)
	metrics := BuildFsHealthMetrics(entries, statfsFixture, 64, 1)
	for _, m := range metrics {
		if m.Name == MetricFsMountsTruncated {
			t.Fatal("未截断不应产出 fs_mounts_truncated")
		}
	}
}

// TestBuildFsHealthMetrics_TagBound 标签有界：超长挂载点截断。
func TestBuildFsHealthMetrics_TagBound(t *testing.T) {
	long := "/" + strings.Repeat("a", 500)
	entries := []MountEntry{{MountPoint: long, Fstype: "ext4", Source: "/dev/sda1"}}
	metrics := BuildFsHealthMetrics(entries, statfsFixture, 64, 1)
	if len(metrics) == 0 {
		t.Fatal("应有指标产出")
	}
	if got := metrics[0].Tags["mountpoint"]; len(got) != metricTagTrunc {
		t.Errorf("标签应截断到 %d，got %d", metricTagTrunc, len(got))
	}
}

// TestBuildFsHealthMetrics_ZeroCap 上限配置非法（<=0）回落包内缺省。
func TestBuildFsHealthMetrics_ZeroCap(t *testing.T) {
	entries := ParseMountinfo(fixtureMountinfo)
	// 缺省 64：6 条候选全发，无截断指标。
	metrics := BuildFsHealthMetrics(entries, statfsFixture, 0, 1)
	for _, m := range metrics {
		if m.Name == MetricFsMountsTruncated {
			t.Fatal("上限回落缺省后不应截断")
		}
	}
}

// TestFsHealthTask_DoCollect 任务端到端（夹具 mountinfo + 注入 statfs）。
func TestFsHealthTask_DoCollect(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(path, []byte(fixtureMountinfo), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	tk := NewFsHealthTask(fsHealthCfg())
	tk.MountinfoPath = path
	tk.statfsFn = statfsFixture
	metrics, err := tk.DoCollect(fsHealthTs())
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	if len(metrics) == 0 {
		t.Fatal("应有指标产出")
	}
	for _, m := range metrics {
		if m.Name != MetricFsMountsTruncated && m.Tags["mountpoint"] == "" {
			t.Errorf("%s 缺 mountpoint 标签", m.Name)
		}
		if m.TsNs != uint64(fsHealthTs().UnixNano()) {
			t.Errorf("%s TsNs = %d", m.Name, m.TsNs)
		}
	}
}

// TestFsHealthTask_UnsupportedMountinfo mountinfo 不可读（非 Linux/权限）
// → 结构化 unsupported 错误进采集器自观测，不伪造读数。
func TestFsHealthTask_UnsupportedMountinfo(t *testing.T) {
	tk := NewFsHealthTask(fsHealthCfg())
	tk.MountinfoPath = filepath.Join(t.TempDir(), "does-not-exist")
	metrics, err := tk.DoCollect(fsHealthTs())
	if err == nil {
		t.Fatal("mountinfo 缺席应返回错误")
	}
	if !strings.Contains(err.Error(), "fs_health unsupported") {
		t.Errorf("错误应带 unsupported 口径: %v", err)
	}
	if len(metrics) != 0 {
		t.Errorf("unsupported 时不应有指标: %d", len(metrics))
	}
}

// TestFsHealthTask_Fields 任务名/间隔沿用配置（Manager 侧注册开关见
// manager_test.go 的 enabled=false 回归）。
func TestFsHealthTask_Fields(t *testing.T) {
	tk := NewFsHealthTask(fsHealthCfg())
	if tk.GetName() != "disk_fs_health" {
		t.Errorf("name = %q, want disk_fs_health", tk.GetName())
	}
	if tk.Interval != 30 {
		t.Errorf("interval = %d, want 30", tk.Interval)
	}
	if tk.MountinfoPath != "/proc/self/mountinfo" {
		t.Errorf("mountinfo path = %q", tk.MountinfoPath)
	}
}
