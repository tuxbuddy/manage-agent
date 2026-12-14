package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeFiles 在 root 下写 fixture 树（路径相对 root，值为文件内容）。
func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
}

// TestCollectEDACTestdataFixture：仓内提交的 EDAC sysfs fixture 树
// （testdata/edac，#60 端到端用例复用）。
func TestCollectEDACTestdataFixture(t *testing.T) {
	res := collectEDAC(filepath.Join("testdata", "edac"))
	if !res.Available {
		t.Fatalf("fixture 应可用，reason=%q", res.Reason)
	}
	if len(res.MCs) != 2 {
		t.Fatalf("mc 数 = %d, want 2", len(res.MCs))
	}
	if res.MCs[0].CE != 12 || res.MCs[0].UE != 1 {
		t.Fatalf("mc0 = %+v", res.MCs[0])
	}
	if len(res.MCs[0].Dimms) != 2 || !res.MCs[0].Dimms[0].HasCount {
		t.Fatalf("mc0 dimms = %+v", res.MCs[0].Dimms)
	}
}

// TestCollectEDACFixture：真实 sysfs 形态 fixture——mc 级计数 + dimm 标签
// + dimm 级计数（成对才认）。
func TestCollectEDACFixture(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"mc0/ce_count":      "12\n",
		"mc0/ue_count":      "1\n",
		"mc0/dimm0/label":   "CH0_DIMM0\n",
		"mc0/dimm0/ce_count": "7\n",
		"mc0/dimm0/ue_count": "1\n",
		"mc0/dimm1/label":   "CH0_DIMM1\n", // 驱动未提供逐条计数
		"mc1/ce_count":      "0\n",
		"mc1/ue_count":      "0\n",
		"uevent":            "DEVNAME=mc0\n", // 非 mc 目录不参与
	})
	res := collectEDAC(root)
	if !res.Available {
		t.Fatalf("应可用，reason=%q", res.Reason)
	}
	if len(res.MCs) != 2 {
		t.Fatalf("mc 数 = %d, want 2", len(res.MCs))
	}
	mc0 := res.MCs[0]
	if mc0.ID != "mc0" || mc0.CE != 12 || mc0.UE != 1 {
		t.Fatalf("mc0 = %+v", mc0)
	}
	if len(mc0.Dimms) != 2 {
		t.Fatalf("dimm 数 = %d, want 2", len(mc0.Dimms))
	}
	if mc0.Dimms[0].Label != "CH0_DIMM0" || !mc0.Dimms[0].HasCount ||
		mc0.Dimms[0].CE != 7 || mc0.Dimms[0].UE != 1 {
		t.Fatalf("dimm0 = %+v", mc0.Dimms[0])
	}
	if mc0.Dimms[1].Label != "CH0_DIMM1" || mc0.Dimms[1].HasCount {
		t.Fatalf("dimm1 不应有计数: %+v", mc0.Dimms[1])
	}
	if res.MCs[1].CE != 0 || res.MCs[1].UE != 0 || len(res.MCs[1].Dimms) != 0 {
		t.Fatalf("mc1 = %+v", res.MCs[1])
	}
}

// TestCollectEDACMissingRoot：sysfs 不存在（VM/桌面典型）→ 显式不可用 +
// 结构化原因，不伪造读数。
func TestCollectEDACMissingRoot(t *testing.T) {
	res := collectEDAC(filepath.Join(t.TempDir(), "no-such-edac"))
	if res.Available {
		t.Fatal("缺失根不应可用")
	}
	if !strings.Contains(res.Reason, "不存在") {
		t.Fatalf("reason = %q", res.Reason)
	}
}

// TestCollectEDACEmptyTree：根存在但无 mc* 控制器 → 显式不可用。
func TestCollectEDACEmptyTree(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"version": "1\n"})
	res := collectEDAC(root)
	if res.Available {
		t.Fatal("空树不应可用")
	}
	if !strings.Contains(res.Reason, "无 mc*") {
		t.Fatalf("reason = %q", res.Reason)
	}
}

// TestCollectEDACBadCounter：计数内容坏 → 不猜 0，整体显式不可用。
func TestCollectEDACBadCounter(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"mc0/ce_count": "not-a-number\n",
		"mc0/ue_count": "0\n",
	})
	res := collectEDAC(root)
	if res.Available {
		t.Fatal("坏计数不应伪造可用")
	}
	if !strings.Contains(res.Reason, "不可读") || !strings.Contains(res.Reason, "不是无符号整数") {
		t.Fatalf("reason = %q", res.Reason)
	}
}

// TestCollectEDACPartialFailure：一个控制器坏、另一个好 → 可用 + 附注
// （坏的不吞错，好的照常上报）。
func TestCollectEDACPartialFailure(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"mc0/ce_count": "bad\n",
		"mc0/ue_count": "0\n",
		"mc1/ce_count": "3\n",
		"mc1/ue_count": "0\n",
	})
	res := collectEDAC(root)
	if !res.Available {
		t.Fatalf("应可用，reason=%q", res.Reason)
	}
	if len(res.MCs) != 1 || res.MCs[0].ID != "mc1" {
		t.Fatalf("MCs = %+v", res.MCs)
	}
	if !strings.Contains(res.Note, "mc0") {
		t.Fatalf("Note 应含失败控制器: %q", res.Note)
	}
}

// TestCollectEDACBounds：控制器数量有界（防标签膨胀）。
func TestCollectEDACBounds(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{}
	for i := 0; i < maxEDACMCs+4; i++ {
		id := "mc" + itoa(int64(i))
		files[id+"/ce_count"] = "0\n"
		files[id+"/ue_count"] = "0\n"
	}
	writeFiles(t, root, files)
	res := collectEDAC(root)
	if len(res.MCs) != maxEDACMCs {
		t.Fatalf("mc 数 = %d, want %d", len(res.MCs), maxEDACMCs)
	}
}

// TestBuildGroupsEDAC：有读数 → mc 级 + dimm 级计数指标，标签带 mc/dimm。
func TestBuildGroupsEDAC(t *testing.T) {
	res := &CollectResult{
		Mode: "smart", Status: "ok",
		EDAC: EDACResult{
			Available: true,
			MCs: []EDACMC{{
				ID: "mc0", CE: 12, UE: 1,
				Dimms: []EDACDimm{
					{Label: "CH0_DIMM0", CE: 7, UE: 1, HasCount: true},
					{Label: "CH0_DIMM1"},
				},
			}},
		},
	}
	groups := buildGroups(res)
	byKey := map[string][]map[string]string{}
	var ceVals []float64
	for _, m := range groups[0].Metrics {
		if m.Name == "disk_health.edac.ce_count" {
			byKey["ce"] = append(byKey["ce"], m.Tags)
			ceVals = append(ceVals, m.GetNumValue())
		}
		if m.Name == "disk_health.edac.unavailable" {
			t.Fatal("有读数不应发 unavailable")
		}
	}
	// mc 级（带 dimms 列表）+ dimm 级（有计数的那条）。
	if len(byKey["ce"]) != 2 {
		t.Fatalf("ce_count 指标数 = %d, want 2", len(byKey["ce"]))
	}
	if byKey["ce"][0]["mc"] != "mc0" || byKey["ce"][0]["dimms"] != "CH0_DIMM0+CH0_DIMM1" {
		t.Fatalf("mc 级标签 = %+v", byKey["ce"][0])
	}
	if byKey["ce"][1]["dimm"] != "CH0_DIMM0" {
		t.Fatalf("dimm 级标签 = %+v", byKey["ce"][1])
	}
	if ceVals[0] != 12 || ceVals[1] != 7 {
		t.Fatalf("ce 值 = %v, want [12 7]", ceVals)
	}
}

// TestBuildGroupsEDACUnavailable：源缺失 → 显式 unavailable + unsupported
// 质量标注，不发任何计数。
func TestBuildGroupsEDACUnavailable(t *testing.T) {
	res := &CollectResult{
		Mode: "smart", Status: "ok",
		EDAC: EDACResult{Reason: "EDAC sysfs 不存在: /sys/devices/system/edac"},
	}
	groups := buildGroups(res)
	var unavailTags map[string]string
	var unavailVal string
	for _, m := range groups[0].Metrics {
		if strings.HasPrefix(m.Name, "disk_health.edac.") && m.Name != "disk_health.edac.unavailable" {
			t.Fatalf("不可用时不应发计数: %s", m.Name)
		}
		if m.Name == "disk_health.edac.unavailable" {
			unavailTags = m.Tags
			unavailVal = m.GetStrValue()
		}
	}
	if unavailTags == nil {
		t.Fatal("应发 unavailable 指标")
	}
	if unavailTags["quality"] != "unsupported" || unavailTags["source"] != "edac" {
		t.Fatalf("unavailable 标签 = %+v", unavailTags)
	}
	if !strings.Contains(unavailVal, "不存在") {
		t.Fatalf("unavailable 值 = %q", unavailVal)
	}
}
