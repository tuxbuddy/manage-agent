package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestFilterCandidateDisks：伪设备排除 + 候选前缀保留（USB 盘必须在内，
// issue 案例就是外置 USB SSD）+ 数量封顶。
func TestFilterCandidateDisks(t *testing.T) {
	in := []string{
		"loop0", "loop1", "ram0", "zram0", "sr0", "dm-0", "md0",
		"sda", "sdb", "nvme0n1", "vda", "xvda", "mmcblk0", "hda",
		"fd0", "sda1", // sda1 不会出现在 /sys/block，出现也应被 sd 前缀保留（整盘语义由枚举保证）
	}
	got := filterCandidateDisks(in)
	want := map[string]bool{
		"sda": true, "sdb": true, "nvme0n1": true, "vda": true,
		"xvda": true, "mmcblk0": true, "hda": true, "sda1": true,
	}
	if len(got) != len(want) {
		t.Fatalf("候选集大小 = %d (%v), want %d", len(got), got, len(want))
	}
	for _, n := range got {
		if !want[n] {
			t.Fatalf("不应入选: %s", n)
		}
	}
	// 上限封顶。
	big := make([]string, 0, maxDevices+10)
	for i := 0; i < maxDevices+10; i++ {
		big = append(big, "sd"+string(rune('a'+i%26))+itoa(int64(i)))
	}
	if n := len(filterCandidateDisks(big)); n > maxDevices {
		t.Fatalf("应封顶 %d，got %d", maxDevices, n)
	}
}

// TestIsPartitionOf：kmsg 分区名归整盘（sda1→sda、nvme0n1p2→nvme0n1、
// mmcblk0p1→mmcblk0），非分区不误配。
func TestIsPartitionOf(t *testing.T) {
	cases := []struct {
		name, disk string
		want       bool
	}{
		{"sda1", "sda", true},
		{"sda", "sda", false}, // 同名走 == 分支，这里测前缀判定
		{"nvme0n1p2", "nvme0n1", true},
		{"mmcblk0p1", "mmcblk0", true},
		{"sdb1", "sda", false},
		{"nvme1n1", "nvme0n1", false},
		{"sda", "sdb", false},
	}
	for _, c := range cases {
		if got := isPartitionOf(c.name, c.disk); got != c.want {
			t.Fatalf("isPartitionOf(%q, %q) = %v, want %v", c.name, c.disk, got, c.want)
		}
	}
}

// TestKmsgErrorsForDisk：分区计数归并到整盘 + unknown 不误配。
func TestKmsgErrorsForDisk(t *testing.T) {
	scan := KmsgScan{ByDev: map[string]int64{
		"sda": 2, "sda1": 3, "nvme0n1p2": 4, "unknown": 9, "sdb": 1,
	}}
	if got := kmsgErrorsForDisk(scan, "sda"); got != 5 {
		t.Fatalf("sda 应归并 sda+sda1=5，got %d", got)
	}
	if got := kmsgErrorsForDisk(scan, "nvme0n1"); got != 4 {
		t.Fatalf("nvme0n1 应得 4，got %d", got)
	}
	if got := kmsgErrorsForDisk(scan, "vda"); got != 0 {
		t.Fatalf("无关盘应 0，got %d", got)
	}
}

// TestAssessDeviceSmartThresholds：SMART 阈值矩阵（三要素/NVMe/kmsg 抬级）。
func TestAssessDeviceSmartThresholds(t *testing.T) {
	clean := &SMARTData{Source: "smartctl-ata", PercentageUsed: -1, CriticalWarning: -1}
	cases := []struct {
		name  string
		in    assessInput
		want  string
		sub   string
	}{
		{
			name: "全部干净",
			in:   assessInput{SMART: clean},
			want: LevelOK,
		},
		{
			name: "有重分配扇区→warn",
			in:   assessInput{SMART: &SMARTData{Source: "smartctl-ata", Reallocated: 12, PercentageUsed: -1, CriticalWarning: -1}},
			want: LevelWarn, sub: "重分配",
		},
		{
			name: "有待处理扇区→warn",
			in:   assessInput{SMART: &SMARTData{Source: "smartctl-ata", Pending: 3, PercentageUsed: -1, CriticalWarning: -1}},
			want: LevelWarn, sub: "待处理",
		},
		{
			name: "有不可修复扇区→critical",
			in:   assessInput{SMART: &SMARTData{Source: "smartctl-ata", Uncorrectable: 1, PercentageUsed: -1, CriticalWarning: -1}},
			want: LevelCritical, sub: "不可修复",
		},
		{
			name: "NVMe 介质错误→critical",
			in:   assessInput{SMART: &SMARTData{Source: "smartctl-nvme", MediaErrors: 1, PercentageUsed: 10, CriticalWarning: 0}},
			want: LevelCritical, sub: "介质错误",
		},
		{
			name: "寿命 87%→warn",
			in:   assessInput{SMART: &SMARTData{Source: "smartctl-nvme", PercentageUsed: 87, CriticalWarning: 0}},
			want: LevelWarn, sub: "寿命",
		},
		{
			name: "寿命 96%→critical",
			in:   assessInput{SMART: &SMARTData{Source: "smartctl-nvme", PercentageUsed: 96, CriticalWarning: 0}},
			want: LevelCritical, sub: "寿命",
		},
		{
			name: "SMART 干净但 kmsg 在报错→至少 warn（不能报 ok）",
			in:   assessInput{SMART: clean, KmsgErrors: 3, KmsgAvailable: true},
			want: LevelWarn, sub: "kmsg",
		},
		{
			name: "SMART 不可达 + kmsg 有错→warn",
			in:   assessInput{SMARTErr: "unknown USB bridge", KmsgErrors: 4, KmsgAvailable: true},
			want: LevelWarn, sub: "kmsg 兜底",
		},
		{
			name: "SMART 不可达 + kmsg 大量错→critical",
			in:   assessInput{SMARTErr: "unknown USB bridge", KmsgErrors: riskKmsgCritical, KmsgAvailable: true},
			want: LevelCritical, sub: "kmsg 兜底",
		},
		{
			name: "SMART 不可达 + kmsg 无错→unknown（覆盖不完整）",
			in:   assessInput{SMARTErr: "smartctl 不在 PATH", KmsgAvailable: true},
			want: LevelUnknown, sub: "覆盖不完整",
		},
		{
			name: "双不可用→unsupported",
			in:   assessInput{SMARTErr: "smartctl 不在 PATH", KmsgAvailable: false},
			want: LevelUnsupported, sub: "不可读",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := assessDevice(c.in)
			if got.Level != c.want {
				t.Fatalf("level = %q, want %q（reason=%q）", got.Level, c.want, got.Reason)
			}
			if c.want != LevelOK && c.sub != "" && !contains(got.Reason, c.sub) {
				t.Fatalf("reason %q 缺少 %q", got.Reason, c.sub)
			}
			if c.want == LevelOK && got.Reason != "" {
				t.Fatalf("干净盘不应带 reason: %q", got.Reason)
			}
		})
	}
}

// TestAssessDeviceTrend：与上次快照比对，任一计数上升即 warn（issue
// 第 4 条「趋势上升即预警」）；下降/持平不预警。用寿命百分比验证纯趋势
// 语义（50% 未触任何绝对阈值，等级只能来自趋势）。
func TestAssessDeviceTrend(t *testing.T) {
	cur := &SMARTData{Source: "smartctl-nvme", PercentageUsed: 50, CriticalWarning: 0}

	// 上升 5% → warn 且 reason 含上升量。
	prevUp := devState{PercentageUsed: 45}
	v := assessDevice(assessInput{SMART: cur, Prev: &prevUp, StateOK: true})
	if v.Level != LevelWarn || !contains(v.Reason, "上升 5%") {
		t.Fatalf("上升应 warn+原因: %+v", v)
	}

	// 持平 → 保持 ok。
	prevFlat := devState{PercentageUsed: 50}
	v = assessDevice(assessInput{SMART: cur, Prev: &prevFlat, StateOK: true})
	if v.Level != LevelOK {
		t.Fatalf("持平不应预警: %+v", v)
	}

	// 下降（换盘/SMART 重置）→ 不预警。
	prevDown := devState{PercentageUsed: 55}
	v = assessDevice(assessInput{SMART: cur, Prev: &prevDown, StateOK: true})
	if v.Level != LevelOK {
		t.Fatalf("下降不应预警: %+v", v)
	}
}

// TestStateRoundtrip：状态文件原子读写 + 首跑不存在的语义。
func TestStateRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "state.json")

	if _, err := loadState(path); !os.IsNotExist(err) {
		t.Fatalf("首跑应 NotExist，got %v", err)
	}
	st := stateFile{Devices: map[string]devState{
		"sda": {Reallocated: 5, Pending: 1, At: "2026-12-13T00:00:00Z"},
	}}
	if err := saveState(path, st); err != nil {
		t.Fatalf("saveState: %v", err)
	}
	got, err := loadState(path)
	if err != nil {
		t.Fatalf("loadState: %v", err)
	}
	if got.Devices["sda"].Reallocated != 5 || got.Devices["sda"].Pending != 1 {
		t.Fatalf("往返不一致: %+v", got)
	}
	// 半截 JSON → 显式错误（调用方降级为无趋势）。
	if err := os.WriteFile(path, []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadState(path); err == nil {
		t.Fatal("坏 JSON 应报错")
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
