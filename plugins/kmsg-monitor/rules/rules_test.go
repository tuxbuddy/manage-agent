package rules

import (
	"strings"
	"testing"
	"time"
)

// fixtureKernelLines 是真实形态的内核日志行样本（dmesg 正文，';' 之后），
// 覆盖内置规则集的典型命中。
var fixtureKernelLines = map[string]string{
	"kernel_bug":      "kernel BUG at mm/filemap.c:2956!",
	"kernel_oops":     "BUG: unable to handle kernel NULL pointer dereference at 0000000000000008",
	"kernel_oops_2":   "Oops: 0000 [#1] PREEMPT SMP PTI",
	"ext4_fs_error":   "EXT4-fs error (device sda1): ext4_find_entry:1611: inode #2: comm ls: bad entry in directory: block out of range?",
	"xfs_fs_error":    `XFS (sdb1): metadata I/O error in "xfs_trans_read_buf_map" at daddr 0x8 len 8 error 5`,
	"xfs_fs_error_2":  "XFS (dm-0): xfs_do_force_shutdown(0x2) called from xfs_buf_iodone_callbacks, flags=0x2",
	"readonly_fs":     "Remounting filesystem read-only",
	"readonly_fs_2":   "mkdir of /mnt/data failed with error -30 Read-only file system",
	"pcie_aer":        "pcieport 0000:00:1c.0: AER: Corrected error received: 0000:00:1c.0",
	"pcie_aer_2":      "PCIe Bus Error: severity=Uncorrected (Fatal), type=Data Link Layer, (Transmitter ID)",
	"mce":             "mce: [Hardware Error]: Machine check events logged",
	"mce_2":           "CPU 1: Machine Check Exception: 0000000000000004",
	"rcu_stall":       "rcu: INFO: rcu_preempt self-detected stalls on CPUs",
	"rcu_stall_2":     "INFO: rcu_sched detected stalls on CPUs/tasks",
	"netdev_watchdog": "NETDEV WATCHDOG: eth0 (igb): transmit queue 0 timed out",
}

// excludedKernelLines 是明确排除的行（归属既有事件源，见包注释）。
var excludedKernelLines = map[string]string{
	"blockio_1":  "blk_update_request: I/O error, dev sda, sector 2621440 op 0x0:(READ 0) flags 0x80700 class 0",
	"blockio_2":  "Buffer I/O error on dev nvme0n1p2, logical block 12, lost async page write",
	"blockio_3":  "end_request: I/O error, dev sdc, sector 9",
	"hungtask":   "INFO: task jbd2/sda-8:251 blocked for more than 120 seconds.",
	"softlockup": "BUG: soft lockup - CPU#2 stuck for 22s! [kworker/u16:3:1234]",
	"oom":        "Out of memory: Killed process 1234 (java) total-vm:8192000kB, anon-rss:4096000kB",
	"oom_killer": "java invoked oom-killer: gfp_mask=0x100cca, order=0, oom_score_adj=0",
}

// quietKernelLines 是普通内核 INFO 行：既不排除也不命中（零误报）。
var quietKernelLines = map[string]string{
	"normal_info": "EXT4-fs (sda1): mounted filesystem with ordered data mode",
	"normal_rcu":  "rcu: Hierarchical RCU implementation.",
}

// TestBuiltinRulesHitFixture 内置规则集对真实样本逐条命中（一条行只应命中
// 预期规则——模式措辞固定不误报）。
func TestBuiltinRulesHitFixture(t *testing.T) {
	engine := NewEngine(mustCompile(t, BuiltinSpecs()))
	if engine.Len() != len(BuiltinSpecs()) {
		t.Fatalf("内置规则应全部编译成功: %d/%d", engine.Len(), len(BuiltinSpecs()))
	}
	for name, line := range fixtureKernelLines {
		wantRule := strings.Split(name, "_2")[0]
		hits := engine.MatchRules(line)
		if len(hits) == 0 {
			t.Errorf("%s: %q 未命中任何规则", name, line)
			continue
		}
		if hits[0].Name != wantRule {
			t.Errorf("%s: %q 命中 %q，want %q", name, line, hits[0].Name, wantRule)
		}
	}
}

// TestExcludedBoundary 排除名单先行：既有事件源覆盖的行不进规则匹配
// （含 "BUG: soft lockup" 这类与 oops 模式前缀重叠的行）。
func TestExcludedBoundary(t *testing.T) {
	engine := NewEngine(mustCompile(t, BuiltinSpecs()))
	for name, line := range excludedKernelLines {
		if Excluded(line) != true {
			t.Errorf("%s: %q 应被排除名单剔除", name, line)
		}
		if hits := engine.MatchRules(line); len(hits) > 0 {
			t.Errorf("%s: %q 不应命中规则，got %v", name, line, hits[0].Name)
		}
	}
	for _, line := range fixtureKernelLines {
		if Excluded(line) {
			t.Errorf("命中样本不应被排除: %q", line)
		}
	}
	// 普通 INFO 行：既不排除也不命中（零误报）。
	for name, line := range quietKernelLines {
		if Excluded(line) {
			t.Errorf("%s: 普通行不应被排除: %q", name, line)
		}
		if hits := engine.MatchRules(line); len(hits) > 0 {
			t.Errorf("%s: 普通行不应命中规则，got %v", name, hits[0].Name)
		}
	}
}

// TestCompileErrors 坏规则逐条结构化报错（坏正则/空名/非法 severity），
// 不打断其余规则。
func TestCompileErrors(t *testing.T) {
	specs := []Spec{
		{Name: "good", Pattern: "kernel BUG", Severity: SeverityCritical},
		{Name: "", Pattern: "x"},
		{Name: "nopattern", Pattern: ""},
		{Name: "badre", Pattern: "kernel ("},
		{Name: "badsev", Pattern: "x", Severity: "fatal"},
	}
	compiled, errs := Compile(specs)
	if len(compiled) != 1 || compiled[0].Name != "good" {
		t.Fatalf("compiled = %+v", compiled)
	}
	if len(errs) != 4 {
		t.Fatalf("应报 4 条坏规则错误，got %d: %v", len(errs), errs)
	}
}

// TestCompileDefaults 空 severity 缺省 warn。
func TestCompileDefaults(t *testing.T) {
	compiled, errs := Compile([]Spec{{Name: "r", Pattern: "x"}})
	if len(errs) != 0 || len(compiled) != 1 || compiled[0].Severity != SeverityWarn {
		t.Fatalf("compiled = %+v errs = %v", compiled, errs)
	}
}

// TestDedupCooldown 每规则每窗口去重：窗口内首条发射、其余抑制；窗口过后
// 再发；抑制计数如实累计。
func TestDedupCooldown(t *testing.T) {
	d := NewDedup(60 * time.Second)
	base := time.Unix(1000, 0)

	if !d.Allow("ext4_fs_error", base) {
		t.Fatal("首条应发射")
	}
	if d.Allow("ext4_fs_error", base.Add(30*time.Second)) {
		t.Fatal("冷却窗口内应抑制")
	}
	if d.Allow("ext4_fs_error", base.Add(59*time.Second)) {
		t.Fatal("冷却窗口内应抑制")
	}
	if !d.Allow("ext4_fs_error", base.Add(60*time.Second)) {
		t.Fatal("窗口过后应再次发射")
	}
	if !d.Allow("netdev_watchdog", base) {
		t.Fatal("不同规则互不影响")
	}
	if got := d.Suppressed("ext4_fs_error"); got != 2 {
		t.Fatalf("suppressed = %d, want 2", got)
	}
	if got := d.SuppressedTotal(); got != 2 {
		t.Fatalf("total = %d, want 2", got)
	}
	if d.Suppressed("netdev_watchdog") != 0 {
		t.Fatal("未抑制的规则计数应为 0")
	}
}

// TestDedupZeroCooldown 非法冷却（<=0）按永久去重兜底（不支持负语义）。
func TestDedupZeroCooldown(t *testing.T) {
	d := NewDedup(0)
	base := time.Unix(1000, 0)
	if !d.Allow("kernel_bug", base) {
		t.Fatal("首条应发射")
	}
	if d.Allow("kernel_bug", base.Add(100*365*24*time.Hour)) {
		t.Fatal("零冷却应永久抑制")
	}
}

func mustCompile(t *testing.T, specs []Spec) []Rule {
	t.Helper()
	compiled, errs := Compile(specs)
	if len(errs) != 0 {
		t.Fatalf("内置规则编译不应报错: %v", errs)
	}
	return compiled
}
