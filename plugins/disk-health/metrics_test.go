package main

import (
	"strings"
	"testing"
)

// TestBuildGroupsSmartMode：smart 模式 → status=ok、每设备 risk +
// SMART 计数、NVMe 专属项仅 NVMe 来源出现、标签有界。
func TestBuildGroupsSmartMode(t *testing.T) {
	res := &CollectResult{
		Mode: "smart", Status: "ok", StateOK: true,
		Devices: []DeviceResult{
			{
				Dev: "sda", Level: LevelWarn, Reason: "重分配扇区 12",
				SMART: &SMARTData{Source: "smartctl-ata", Reallocated: 12,
					PercentageUsed: -1, CriticalWarning: -1},
				KmsgErrors: 0,
			},
			{
				Dev: "nvme0n1", Level: LevelCritical, Reason: "寿命消耗 96%",
				SMART: &SMARTData{Source: "smartctl-nvme", PercentageUsed: 96,
					CriticalWarning: 0, MediaErrors: 0},
			},
			{
				Dev: "sdb", Level: LevelUnknown, Reason: "覆盖不完整",
				SMARTErr: "unknown USB bridge",
			},
		},
		Kmsg: KmsgScan{Available: true, Total: 2,
			ByDev:   map[string]int64{"sda": 2},
			Samples: []string{"blk_update_request: I/O error, dev sda, sector 1"}},
	}
	groups := buildGroups(res)
	if len(groups) != 1 || groups[0].Name != "disk_health" {
		t.Fatalf("分组错误: %+v", groups)
	}

	byName := map[string]int{}
	var statusVal string
	for _, m := range groups[0].Metrics {
		byName[m.Name]++
		// 标签有界。
		for k, v := range m.Tags {
			if len(v) > metricTagTrunc {
				t.Fatalf("标签 %s.%s 超长: %d", m.Name, k, len(v))
			}
		}
		if m.Name == "disk_health.status" {
			statusVal = m.GetStrValue()
			if m.Tags["mode"] != "smart" {
				t.Fatalf("status mode 标签错误: %+v", m.Tags)
			}
		}
		if m.Name == "disk_health.risk" && m.Tags["dev"] == "sda" {
			if m.GetStrValue() != LevelWarn {
				t.Fatalf("sda risk = %s", m.GetStrValue())
			}
		}
	}
	if statusVal != "ok" {
		t.Fatalf("status = %q", statusVal)
	}
	// sda（ATA）不应有 media_errors；nvme0n1 应有。
	if byName["disk_health.smart.media_errors"] != 1 {
		t.Fatalf("media_errors 应只发 NVMe 一条，got %d", byName["disk_health.smart.media_errors"])
	}
	// SMART 不可达设备带结构化原因指标。
	if byName["disk_health.smart.unavailable"] != 1 {
		t.Fatalf("unavailable 应 1 条，got %d", byName["disk_health.smart.unavailable"])
	}
	if byName["disk_health.kmsg.samples"] != 1 {
		t.Fatalf("kmsg 样本应 1 条，got %d", byName["disk_health.kmsg.samples"])
	}
	// 三条 risk。
	if byName["disk_health.risk"] != 3 {
		t.Fatalf("risk 应 3 条，got %d", byName["disk_health.risk"])
	}
}

// TestBuildGroupsUnsupported：双不可用 → status=unsupported + 原因标签，
// 不发任何 SMART 计数（不伪造读数）。
func TestBuildGroupsUnsupported(t *testing.T) {
	res := &CollectResult{
		Mode: "unsupported", Status: "unsupported",
		Reason: "SMART 不可达（x）且 /dev/kmsg 不可读（y）",
		Devices: []DeviceResult{
			{Dev: "sda", Level: LevelUnsupported, Reason: "SMART 不可达（x）且 /dev/kmsg 不可读", SMARTErr: "x"},
		},
	}
	groups := buildGroups(res)
	counts := map[string]int{}
	var statusTags map[string]string
	for _, m := range groups[0].Metrics {
		counts[m.Name]++
		if m.Name == "disk_health.status" {
			statusTags = m.Tags
			if m.GetStrValue() != "unsupported" {
				t.Fatalf("status = %s", m.GetStrValue())
			}
		}
	}
	if counts["disk_health.smart.reallocated_sector_ct"] != 0 {
		t.Fatal("unsupported 不应发 SMART 计数")
	}
	if statusTags["reason"] == "" {
		t.Fatal("status 应带 reason 标签")
	}
	if counts["disk_health.kmsg.window_io_errors"] != 0 {
		t.Fatal("kmsg 不可用不应发窗口计数")
	}
}

// TestBuildGroupsKmsgOnlyDegraded：kmsg-only → status=degraded + mode 标签
// + 窗口计数带下界语义（truncated 透传）。
func TestBuildGroupsKmsgOnlyDegraded(t *testing.T) {
	res := &CollectResult{
		Mode: "kmsg", Status: "degraded",
		Reason: "SMART 不可达（smartctl/nvme-cli 缺失或全部设备读取失败）: sda: smartctl 不在 PATH",
		Devices: []DeviceResult{
			{Dev: "sda", Level: LevelWarn, Reason: "kmsg 兜底：窗口内 I/O 错误 4", KmsgErrors: 4},
		},
		Kmsg: KmsgScan{Available: true, Truncated: true, Total: 4,
			ByDev: map[string]int64{"sda": 4}},
	}
	groups := buildGroups(res)
	var statusMode, trunc string
	for _, m := range groups[0].Metrics {
		if m.Name == "disk_health.status" {
			statusMode = m.Tags["mode"]
		}
		if m.Name == "disk_health.kmsg.window_io_errors" {
			trunc = m.Tags["truncated"]
			if m.GetNumValue() != 4 {
				t.Fatalf("窗口计数 = %v", m.GetNumValue())
			}
		}
	}
	if statusMode != "kmsg" || trunc != "true" {
		t.Fatalf("mode/truncated = %q/%q", statusMode, trunc)
	}
}

// TestTruncTag：标签截断（超长 reason 不得撑爆单帧）。
func TestTruncTag(t *testing.T) {
	long := strings.Repeat("r", metricTagTrunc+50)
	if got := truncTag(long); len(got) != metricTagTrunc {
		t.Fatalf("截断后长度 = %d", len(got))
	}
	if got := truncTag("short"); got != "short" {
		t.Fatalf("短串不应改动: %q", got)
	}
}
