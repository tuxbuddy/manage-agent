package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestCollectHwmonFixture：提交的 hwmon fixture——三芯片（平台温度 /
// NVMe 控制器归属 / 电压风扇），标签、阈值、device 归属齐全。
func TestCollectHwmonFixture(t *testing.T) {
	res := collectHwmon(filepath.Join("testdata", "hwmon"))
	if !res.Available {
		t.Fatalf("fixture 应可用，reason=%q", res.Reason)
	}
	if len(res.Chips) != 3 {
		t.Fatalf("芯片数 = %d, want 3", len(res.Chips))
	}
	core := res.Chips[0]
	if core.Name != "coretemp" || core.DeviceBase != "" {
		t.Fatalf("coretemp = %+v", core)
	}
	if len(core.Temps) != 1 || core.Temps[0].MilliC != 45000 ||
		core.Temps[0].Label != "Package id 0" || core.Temps[0].MaxMilliC == nil ||
		*core.Temps[0].MaxMilliC != 100000 {
		t.Fatalf("coretemp temp1 = %+v", core.Temps)
	}
	nvme := res.Chips[1]
	if nvme.Name != "nvme" || nvme.DeviceBase != "nvme0" {
		t.Fatalf("nvme = %+v", nvme)
	}
	if len(nvme.Temps) != 1 || nvme.Temps[0].MilliC != 68000 ||
		nvme.Temps[0].Label != "Composite" {
		t.Fatalf("nvme temp1 = %+v", nvme.Temps)
	}
	nct := res.Chips[2]
	if nct.Name != "nct6798" || len(nct.Temps) != 0 {
		t.Fatalf("nct6798 = %+v", nct)
	}
	if len(nct.Ins) != 1 || nct.Ins[0].Value != 12000 || nct.Ins[0].Label != "+12V" {
		t.Fatalf("in1 = %+v", nct.Ins)
	}
	if len(nct.Fans) != 1 || nct.Fans[0].Value != 1234 || nct.Fans[0].Label != "SYS FAN" {
		t.Fatalf("fan1 = %+v", nct.Fans)
	}
}

// TestCollectHwmonMissing：class 缺失 → 显式不可用 + 结构化原因。
func TestCollectHwmonMissing(t *testing.T) {
	res := collectHwmon(filepath.Join(t.TempDir(), "no-hwmon"))
	if res.Available {
		t.Fatal("缺失根不应可用")
	}
	if !strings.Contains(res.Reason, "不存在") {
		t.Fatalf("reason = %q", res.Reason)
	}
}

// TestCollectHwmonEmptyTree：根存在但无 hwmon* → 显式不可用。
func TestCollectHwmonEmptyTree(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"version": "1\n"})
	res := collectHwmon(root)
	if res.Available {
		t.Fatal("空树不应可用")
	}
	if !strings.Contains(res.Reason, "无 hwmon*") {
		t.Fatalf("reason = %q", res.Reason)
	}
}

// TestTempThresholds：阈值口径表驱动——缺省 / 只有 max / crit+max / 倒挂钳制。
func TestTempThresholds(t *testing.T) {
	max := func(v int64) *int64 { return &v }
	cases := []struct {
		name          string
		sensor        HwmonTemp
		wantWarn      float64
		wantCrit      float64
	}{
		{"无阈值文件走缺省", HwmonTemp{}, 70, 85},
		{"仅 max：warn=crit=max", HwmonTemp{MaxMilliC: max(100000)}, 100, 100},
		{"crit+max 各归其位", HwmonTemp{MaxMilliC: max(100000), CritMilliC: max(90000)}, 90, 90},
		{"仅 crit：warn 走缺省", HwmonTemp{CritMilliC: max(95000)}, 70, 95},
	}
	for _, c := range cases {
		warnAt, critAt := tempThresholds(c.sensor)
		if warnAt != c.wantWarn || critAt != c.wantCrit {
			t.Fatalf("%s: warn/crit = %v/%v, want %v/%v",
				c.name, warnAt, critAt, c.wantWarn, c.wantCrit)
		}
		if warnAt > critAt {
			t.Fatalf("%s: warn 倒挂高于 crit: %v > %v", c.name, warnAt, critAt)
		}
	}
}

// TestHwmonMappedDisk：device basename → 整盘（直接命中 / nvme 控制器
// → 命名空间 / 归不上为空）。
func TestHwmonMappedDisk(t *testing.T) {
	disks := []string{"sda", "nvme0n1"}
	cases := []struct {
		base string
		want string
	}{
		{"", ""},
		{"sda", "sda"},
		{"nvme0", "nvme0n1"},
		{"nvme1", ""}, // 无对应命名空间
		{"coretemp.0", ""},
	}
	for _, c := range cases {
		if got := hwmonMappedDisk(c.base, disks); got != c.want {
			t.Fatalf("hwmonMappedDisk(%q) = %q, want %q", c.base, got, c.want)
		}
	}
}

// TestHwmonRiskFindings：无越界不产生 finding；NVMe 越界归属到整盘；
// 平台芯片越界进平台风险。
func TestHwmonRiskFindings(t *testing.T) {
	disks := []string{"nvme0n1"}

	// 无越界（68℃ < 70℃ 缺省 warn）。
	ok := collectHwmon(filepath.Join("testdata", "hwmon"))
	byDev, platforms := hwmonRiskFindings(ok, disks)
	if len(byDev) != 0 || len(platforms) != 0 {
		t.Fatalf("无越界不应有 finding: %v %v", byDev, platforms)
	}

	// NVMe 95℃ ≥ 缺省 crit 85℃ → 归属 nvme0n1，critical。
	crit := collectHwmon(filepath.Join("testdata", "hwmon-crit"))
	byDev, platforms = hwmonRiskFindings(crit, disks)
	f := byDev["nvme0n1"]
	if f == nil || !f.Critical || f.Celsius != 95 {
		t.Fatalf("nvme0n1 finding = %+v", f)
	}
	if len(platforms) != 0 {
		t.Fatalf("已归属磁盘不应再进平台: %+v", platforms)
	}

	// coretemp 101℃ ≥ 芯片 max 100℃ → 平台风险（无磁盘归属）。
	plat := collectHwmon(filepath.Join("testdata", "hwmon-plat"))
	byDev, platforms = hwmonRiskFindings(plat, disks)
	if len(byDev) != 0 {
		t.Fatalf("平台芯片不应归属磁盘: %+v", byDev)
	}
	if len(platforms) != 1 || platforms[0].Chip != "coretemp" ||
		platforms[0].Level != LevelCritical {
		t.Fatalf("platforms = %+v", platforms)
	}
}

// TestAssessDeviceTemperature：温度越界抬级（warn/critical），nil 不影响
// 原判定。
func TestAssessDeviceTemperature(t *testing.T) {
	// SMART 干净 + 无温度 → ok（原语义不变）。
	base := assessInput{
		Dev: "sda", SMART: &SMARTData{Source: "smartctl-ata", PercentageUsed: -1, CriticalWarning: -1},
	}
	if v := assessDevice(base); v.Level != LevelOK {
		t.Fatalf("基线 = %+v", v)
	}
	// 温度 warn 越界 → 至少 warn，理由带温度。
	warnIn := base
	warnIn.Temp = &TempFinding{Chip: "coretemp", Sensor: "Package id 0",
		Celsius: 75, WarnAt: 70, CritAt: 85}
	v := assessDevice(warnIn)
	if v.Level != LevelWarn || !strings.Contains(v.Reason, "温度") {
		t.Fatalf("warn 越界 = %+v", v)
	}
	// 温度 critical → critical。
	critIn := base
	critIn.Temp = &TempFinding{Chip: "nvme", Sensor: "Composite",
		Celsius: 95, WarnAt: 70, CritAt: 85, Critical: true}
	v = assessDevice(critIn)
	if v.Level != LevelCritical || !strings.Contains(v.Reason, "crit") {
		t.Fatalf("crit 越界 = %+v", v)
	}
	// SMART 不可达 + 温度 critical → critical（真实越界优先，覆盖缺口保留在理由里）。
	unsupIn := assessInput{Dev: "sda", SMARTErr: "smartctl 不在 PATH",
		KmsgAvailable: true, Temp: critIn.Temp}
	v = assessDevice(unsupIn)
	if v.Level != LevelCritical || !strings.Contains(v.Reason, "SMART 不可达") {
		t.Fatalf("unsupported+温度 = %+v", v)
	}
}

// TestBuildGroupsHwmon：温度/电压/风扇指标带 chip+sensor 标签；源缺失
// 显式 unavailable；平台风险带 scope=platform。
func TestBuildGroupsHwmon(t *testing.T) {
	res := &CollectResult{
		Mode: "smart", Status: "ok",
		Hwmon: collectHwmon(filepath.Join("testdata", "hwmon")),
		PlatformRisks: []PlatformRisk{{
			Chip: "coretemp", Level: LevelCritical,
			Reason: "温度 101.0℃ ≥ crit 阈值 100.0℃（coretemp/Package id 0）",
		}},
	}
	groups := buildGroups(res)
	counts := map[string]int{}
	var tempTags map[string]string
	var riskTags map[string]string
	for _, m := range groups[0].Metrics {
		counts[m.Name]++
		if m.Name == "disk_health.hwmon.temp_c" && m.Tags["chip"] == "coretemp" {
			tempTags = m.Tags
			if m.GetNumValue() != 45 {
				t.Fatalf("coretemp temp = %v, want 45", m.GetNumValue())
			}
		}
		if m.Name == "disk_health.risk" && m.Tags["scope"] == "platform" {
			riskTags = m.Tags
		}
	}
	if counts["disk_health.hwmon.temp_c"] != 2 {
		t.Fatalf("temp_c 指标数 = %d, want 2", counts["disk_health.hwmon.temp_c"])
	}
	if counts["disk_health.hwmon.voltage_v"] != 1 || counts["disk_health.hwmon.fan_rpm"] != 1 {
		t.Fatalf("voltage/fan = %d/%d", counts["disk_health.hwmon.voltage_v"],
			counts["disk_health.hwmon.fan_rpm"])
	}
	if tempTags == nil || tempTags["sensor"] != "Package id 0" {
		t.Fatalf("temp 标签 = %+v", tempTags)
	}
	if riskTags == nil || riskTags["dev"] != "coretemp" ||
		riskTags["level"] != LevelCritical {
		t.Fatalf("平台 risk 标签 = %+v", riskTags)
	}

	// 源缺失 → unavailable + unsupported，不发任何读数。
	res = &CollectResult{Mode: "smart", Status: "ok",
		Hwmon: HwmonResult{Reason: "hwmon sysfs 不存在: /sys/class/hwmon"}}
	groups = buildGroups(res)
	var unavailTags map[string]string
	for _, m := range groups[0].Metrics {
		if strings.HasPrefix(m.Name, "disk_health.hwmon.") &&
			m.Name != "disk_health.hwmon.unavailable" {
			t.Fatalf("不可用时不应发读数: %s", m.Name)
		}
		if m.Name == "disk_health.hwmon.unavailable" {
			unavailTags = m.Tags
		}
	}
	if unavailTags == nil || unavailTags["quality"] != "unsupported" ||
		unavailTags["source"] != "hwmon" {
		t.Fatalf("unavailable 标签 = %+v", unavailTags)
	}
}
