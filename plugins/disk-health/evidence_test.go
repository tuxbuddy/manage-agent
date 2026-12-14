package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
)

// mustMarshalEvidence 序列化证据记录（测试用）。
func mustMarshalEvidence(t *testing.T, e Evidence) []byte {
	t.Helper()
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("marshal evidence: %v", err)
	}
	return raw
}

// assertEvidenceContract 对每条记录执行证据契约校验 + 共享 bpf-event 校验
// （发射前把关的同一套规则），并断言基础字段齐全。
func assertEvidenceContract(t *testing.T, records []Evidence, resourceID string) {
	t.Helper()
	seen := map[string]bool{}
	for _, e := range records {
		if err := e.validate(); err != nil {
			t.Fatalf("evidence %s 不符合契约: %v", e.EvidenceID, err)
		}
		raw := mustMarshalEvidence(t, e)
		if err := bpfevent.ValidateEvent(raw); err != nil {
			t.Fatalf("evidence %s 不符合 bpf-event/v1: %v", e.EvidenceID, err)
		}
		if e.ResourceID != resourceID {
			t.Fatalf("resource_id = %q, want %q", e.ResourceID, resourceID)
		}
		if e.EvidenceID == "" || !strings.HasPrefix(e.EvidenceID, "ev_") {
			t.Fatalf("evidence_id = %q", e.EvidenceID)
		}
		if seen[e.EvidenceID] {
			t.Fatalf("evidence_id 重复: %q", e.EvidenceID)
		}
		seen[e.EvidenceID] = true
		if _, err := time.Parse(time.RFC3339, e.ObservedAt); err != nil {
			t.Fatalf("observed_at = %q: %v", e.ObservedAt, err)
		}
		if e.ObservedAt[len(e.ObservedAt)-1] != 'Z' {
			t.Fatalf("observed_at 需 UTC: %q", e.ObservedAt)
		}
	}
}

// TestBuildEvidenceFindings：劣化样本 → SMART/kmsg/EDAC 三类 valid 证据，
// 字段、标签、编号齐全且过双契约校验。
func TestBuildEvidenceFindings(t *testing.T) {
	res := &CollectResult{
		Mode: "smart", Status: "ok", Lookback: 65 * time.Minute,
		Devices: []DeviceResult{
			{
				Dev: "sda", Level: LevelCritical, Reason: "离线不可修复扇区 2",
				SMART: &SMARTData{Source: "smartctl-ata", Reallocated: 103,
					Pending: 8, Uncorrectable: 2, PercentageUsed: -1, CriticalWarning: -1},
				KmsgErrors: 3,
			},
		},
		Kmsg: KmsgScan{Available: true, Total: 4, ByDev: map[string]int64{"sda": 3}},
		EDAC: EDACResult{
			Available: true,
			MCs:       []EDACMC{{ID: "mc0", CE: 12, UE: 1}},
		},
	}
	records := buildEvidence(res, "res_e2e_host", time.Now())
	if len(records) != 5 {
		t.Fatalf("记录数 = %d, want 5（3 SMART + 1 kmsg + 1 EDAC）: %+v",
			len(records), records)
	}
	assertEvidenceContract(t, records, "res_e2e_host")

	byKind := map[string][]Evidence{}
	for _, e := range records {
		byKind[e.Kind] = append(byKind[e.Kind], e)
	}
	if len(byKind[KindDiskSmart]) != 3 {
		t.Fatalf("disk.smart = %d, want 3", len(byKind[KindDiskSmart]))
	}
	attrs := map[string]float64{}
	for _, e := range byKind[KindDiskSmart] {
		if e.Quality != QualityValid || e.Value == nil {
			t.Fatalf("SMART 记录应 valid+value: %+v", e)
		}
		attrs[e.Labels["attr"]] = *e.Value
		if e.Labels["dev"] != "sda" || e.Labels["source"] != "smartctl-ata" {
			t.Fatalf("SMART 标签 = %+v", e.Labels)
		}
	}
	if attrs["reallocated_sector_ct"] != 103 ||
		attrs["current_pending_sector"] != 8 ||
		attrs["offline_uncorrectable"] != 2 {
		t.Fatalf("SMART 计数 = %+v", attrs)
	}
	if len(byKind[KindBlockioError]) != 1 {
		t.Fatalf("blockio.error = %d, want 1", len(byKind[KindBlockioError]))
	}
	kmsg := byKind[KindBlockioError][0]
	if *kmsg.Value != 3 || kmsg.Window != "65m" {
		t.Fatalf("kmsg 记录 = %+v", kmsg)
	}
	if len(byKind[KindMemoryEDAC]) != 1 {
		t.Fatalf("memory.edac = %d, want 1", len(byKind[KindMemoryEDAC]))
	}
	edac := byKind[KindMemoryEDAC][0]
	if *edac.Value != 1 || edac.Labels["mc"] != "mc0" ||
		edac.Labels["ce_count"] != "12" {
		t.Fatalf("EDAC 记录 = %+v", edac)
	}
}

// TestBuildEvidenceUnsupported：源缺席 → 对应 kind 的 unsupported + reason
// 记录（判据 2），过双契约校验（value 为线格式占位，quality 承载语义）。
func TestBuildEvidenceUnsupported(t *testing.T) {
	res := &CollectResult{
		Mode: "unsupported", Status: "unsupported",
		Devices: []DeviceResult{
			{Dev: "sda", Level: LevelUnsupported, SMARTErr: "smartctl 不在 PATH"},
		},
		Kmsg: KmsgScan{Available: false, Reason: "open /dev/kmsg: permission denied"},
		EDAC: EDACResult{Reason: "EDAC sysfs 不存在: /sys/devices/system/edac"},
	}
	records := buildEvidence(res, "res_vm_host", time.Now())
	if len(records) != 3 {
		t.Fatalf("记录数 = %d, want 3: %+v", len(records), records)
	}
	assertEvidenceContract(t, records, "res_vm_host")
	byKind := map[string]Evidence{}
	for _, e := range records {
		byKind[e.Kind] = e
	}
	for _, kind := range []string{KindDiskSmart, KindBlockioError, KindMemoryEDAC} {
		e, ok := byKind[kind]
		if !ok {
			t.Fatalf("缺 %s 的 unsupported 记录", kind)
		}
		if e.Quality != QualityUnsupported || e.Reason == "" {
			t.Fatalf("%s 记录 quality/reason = %q/%q", kind, e.Quality, e.Reason)
		}
		if e.Labels["quality"] != QualityUnsupported || e.Labels["reason"] == "" {
			t.Fatalf("%s labels 缺质量标注: %+v", kind, e.Labels)
		}
		if e.Value == nil || *e.Value != 0 {
			t.Fatalf("%s unsupported value 应为占位 0: %+v", kind, e.Value)
		}
	}
	if !strings.Contains(byKind[KindDiskSmart].Reason, "smartctl 不在 PATH") {
		t.Fatalf("SMART reason = %q", byKind[KindDiskSmart].Reason)
	}
	if !strings.Contains(byKind[KindMemoryEDAC].Reason, "EDAC sysfs 不存在") {
		t.Fatalf("EDAC reason = %q", byKind[KindMemoryEDAC].Reason)
	}
}

// TestBuildEvidenceHealthy：源可用且无 findings → 不产证据（指标面已
// 承载健康状态，不发空话事件）。
func TestBuildEvidenceHealthy(t *testing.T) {
	res := &CollectResult{
		Mode: "smart", Status: "ok",
		Devices: []DeviceResult{{
			Dev: "sda", Level: LevelOK,
			SMART: &SMARTData{Source: "smartctl-ata", PercentageUsed: -1, CriticalWarning: -1},
		}},
		Kmsg: KmsgScan{Available: true},
		EDAC: EDACResult{Available: true, MCs: []EDACMC{{ID: "mc0"}}},
	}
	if records := buildEvidence(res, "res_ok", time.Now()); len(records) != 0 {
		t.Fatalf("健康态不应产证据: %+v", records)
	}
}

// TestEvidenceValidate：契约硬规则表驱动（valid/unsupported 配对、编号/
// 资源/kind 形态）。
func TestEvidenceValidate(t *testing.T) {
	base := func() Evidence {
		v := float64(1)
		return Evidence{
			EvidenceID: "ev_1001", ResourceID: "res_x", Source: evidenceSource,
			Kind: KindDiskSmart, ObservedAt: "2026-12-14T00:00:00Z",
			Value: &v, Unit: evidenceUnit, Window: "instant",
			Quality: QualityValid, Schema: evidenceSchema,
		}
	}
	cases := []struct {
		name   string
		mutate func(*Evidence)
		want   string
	}{
		{"合法 valid", func(*Evidence) {}, ""},
		{"缺 evidence_id", func(e *Evidence) { e.EvidenceID = "" }, "evidence_id"},
		{"编号形态错", func(e *Evidence) { e.EvidenceID = "ev_abc" }, "evidence_id"},
		{"缺 resource_id", func(e *Evidence) { e.ResourceID = "" }, "resource_id"},
		{"kind 形态错", func(e *Evidence) { e.Kind = "DiskSmart" }, "kind"},
		{"valid 缺 value", func(e *Evidence) { e.Value = nil }, "value"},
		{"valid 带 reason", func(e *Evidence) { e.Reason = "x" }, "reason"},
		{"unsupported 缺 reason", func(e *Evidence) {
			e.Quality = QualityUnsupported
		}, "reason"},
		{"未知 quality", func(e *Evidence) { e.Quality = "great" }, "quality"},
	}
	for _, c := range cases {
		e := base()
		c.mutate(&e)
		err := e.validate()
		if c.want == "" {
			if err != nil {
				t.Fatalf("%s: 意外错误 %v", c.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: err = %v, want 含 %q", c.name, err, c.want)
		}
	}
}

// TestResourceIDFromHostname：资源标识推导（对齐 system-monitor 口径）。
func TestResourceIDFromHostname(t *testing.T) {
	cases := []struct{ host, want string }{
		{"root@pi-01", "res_root_pi_01"},
		{"My-Host.Local", "res_my_host_local"},
		{"node01", "res_node01"},
		{"", "res_unknown"},
		{"---", "res_unknown"},
	}
	for _, c := range cases {
		if got := resourceIDFromHostname(c.host); got != c.want {
			t.Fatalf("resourceIDFromHostname(%q) = %q, want %q", c.host, got, c.want)
		}
	}
}

// TestWindowString：证据窗口形态。
func TestWindowString(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{0, "instant"},
		{65 * time.Minute, "65m"},
		{90 * time.Second, "90s"},
	}
	for _, c := range cases {
		if got := windowString(c.d); got != c.want {
			t.Fatalf("windowString(%v) = %q, want %q", c.d, got, c.want)
		}
	}
}

// TestPushEvidenceRejectsInvalid：发射前把关——不合规记录整轮拒绝
// （宁缺毋滥），不产生任何推送；空列表直接返回。
func TestPushEvidenceRejectsInvalid(t *testing.T) {
	if err := pushEvidence("disk_health", "v1", nil); err != nil {
		t.Fatalf("空列表应直接返回: %v", err)
	}
	bad := []Evidence{{
		EvidenceID: "not-ev", ResourceID: "res_x", Source: evidenceSource,
		Kind: KindDiskSmart, ObservedAt: "2026-12-14T00:00:00Z",
		Unit: evidenceUnit, Quality: QualityValid, Schema: evidenceSchema,
	}}
	err := pushEvidence("disk_health", "v1", bad)
	if err == nil || !strings.Contains(err.Error(), "Evidence Contract") {
		t.Fatalf("应拒绝非法记录: %v", err)
	}
}
