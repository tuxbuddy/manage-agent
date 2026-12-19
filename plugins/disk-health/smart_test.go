package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

const ataFixture = `smartctl 7.4 2023-08-01 r5530 [x86_64-linux-6.6.0] (local build)
=== START OF READ SMART DATA SECTION ===
SMART Attributes Data Structure revision number: 10
Vendor Specific SMART Attributes with Thresholds:
ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE
  5 Reallocated_Sector_Ct   0x0033   100   100   010    Pre-fail  Always       -       0
  9 Power_On_Hours          0x0032   085   085   000    Old_age   Always       -       12345
197 Current_Pending_Sector  0x0032   098   098   000    Old_age   Always       -       7
198 Offline_Uncorrectable   0x0032   100   100   000    Old_age   Always       -       2
199 UDMA_CRC_Error_Count    0x0032   200   200   000    Old_age   Always       -       0
`

const nvmeSmartctlFixture = `smartctl 7.4 2023-08-01 r5530 [x86_64-linux-6.6.0] (local build)
=== START OF READ SMART DATA SECTION ===
SMART/Health Information (NVMe Log 0x02)
Critical Warning:                   0x04
Temperature:                        44 Celsius
Available Spare:                    100%
Available Spare Threshold:          10%
Percentage Used:                    87%
Data Units Read:                    1,234 [632 MB]
Media and Data Integrity Errors:    3
Error Information Log Entries:      12
`

const nvmeCliFixture = `percentage_used     : 12%
media_errors        : 5
critical_warning    : 0x02
temperature         : 40c
`

// TestParseSmartctlATA 校验 ATA 三要素解析（RAW 多段/带括号容错）。
func TestParseSmartctlATA(t *testing.T) {
	data, ok := parseSmartctlATA(ataFixture)
	if !ok {
		t.Fatal("应识别 ATA 属性表")
	}
	if data.Source != "smartctl-ata" {
		t.Fatalf("source = %s", data.Source)
	}
	if data.Reallocated != 0 || data.Pending != 7 || data.Uncorrectable != 2 {
		t.Fatalf("三要素解析错误: %+v", data)
	}
	if data.PercentageUsed != -1 || data.CriticalWarning != -1 {
		t.Fatalf("来源未提供的项应为 -1: %+v", data)
	}
	// 无属性表的输出必须 ok=false（绝不猜）。
	if _, ok := parseSmartctlATA("SMART support is: Unavailable"); ok {
		t.Fatal("无属性表不应识别成功")
	}
}

// TestParseSmartctlNVMe 校验 smartctl 的 NVMe 段解析。
func TestParseSmartctlNVMe(t *testing.T) {
	data, ok := parseSmartctlNVMe(nvmeSmartctlFixture)
	if !ok {
		t.Fatal("应识别 NVMe 段")
	}
	if data.Source != "smartctl-nvme" {
		t.Fatalf("source = %s", data.Source)
	}
	if data.MediaErrors != 3 || data.PercentageUsed != 87 || data.CriticalWarning != 4 {
		t.Fatalf("NVMe 项解析错误: %+v", data)
	}
}

// TestParseSmartctlDispatch 校验 smartctl 输出先按 NVMe 再按 ATA 分派。
func TestParseSmartctlDispatch(t *testing.T) {
	if d, ok := parseSmartctl(nvmeSmartctlFixture); !ok || d.Source != "smartctl-nvme" {
		t.Fatalf("NVMe 输出分派错误: %+v %v", d, ok)
	}
	if d, ok := parseSmartctl(ataFixture); !ok || d.Source != "smartctl-ata" {
		t.Fatalf("ATA 输出分派错误: %+v %v", d, ok)
	}
}

// TestParseNvmeCli 校验 nvme smart-log 回退解析。
func TestParseNvmeCli(t *testing.T) {
	data, ok := parseNvmeCli(nvmeCliFixture)
	if !ok {
		t.Fatal("应识别 nvme smart-log 字段")
	}
	if data.Source != "nvme-cli" || data.MediaErrors != 5 ||
		data.PercentageUsed != 12 || data.CriticalWarning != 2 {
		t.Fatalf("nvme-cli 解析错误: %+v", data)
	}
}

// smartCollectorFixture 构造带假命令执行的 collector。
func smartCollectorFixture(smartctlPath, nvmePath string, fn smartRunFn) *smartCollector {
	return &smartCollector{smartctl: smartctlPath, nvme: nvmePath, run: fn}
}

// TestSmartCollectorUSBBridgeUnreachable：smartctl 报「unknown USB bridge」
// （issue 真实案例）→ 返回 nil + 结构化 reason，绝不编造数据。
func TestSmartCollectorUSBBridgeUnreachable(t *testing.T) {
	c := smartCollectorFixture("/usr/sbin/smartctl", "", func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return []byte("SMART support is: Unavailable\nUnknown USB bridge\n"), errors.New("exit status 2")
	})
	data, reason := c.collect(context.Background(), "sda")
	if data != nil {
		t.Fatalf("SMART 不可达应返回 nil: %+v", data)
	}
	if !strings.Contains(reason, "usb bridge") {
		t.Fatalf("reason 应含桥接信息: %q", reason)
	}
}

// TestSmartCollectorFallbackChain：smartctl 缺失 → NVMe 设备走 nvme-cli；
// 非 NVMe 设备不尝试 nvme-cli，reason 如实说明工具缺失。
func TestSmartCollectorFallbackChain(t *testing.T) {
	c := smartCollectorFixture("", "/usr/sbin/nvme", func(_ context.Context, bin string, args ...string) ([]byte, error) {
		if strings.HasSuffix(bin, "nvme") && args[0] == "smart-log" {
			return []byte(nvmeCliFixture), nil
		}
		return nil, errors.New("unexpected")
	})
	data, reason := c.collect(context.Background(), "nvme0n1")
	if data == nil || data.Source != "nvme-cli" {
		t.Fatalf("NVMe 应回退 nvme-cli: %+v (%s)", data, reason)
	}
	data2, reason2 := c.collect(context.Background(), "sda")
	if data2 != nil {
		t.Fatalf("非 NVMe 不应尝试 nvme-cli: %+v", data2)
	}
	if !strings.Contains(reason2, "smartctl 不在 PATH") {
		t.Fatalf("reason 应说明 smartctl 缺失: %q", reason2)
	}
}

// TestSmartCollectorPermissionDenied：权限不足也是结构化 reason。
func TestSmartCollectorPermissionDenied(t *testing.T) {
	c := smartCollectorFixture("/usr/sbin/smartctl", "", func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return []byte("smartctl open device: Permission denied\n"), errors.New("exit status 2")
	})
	data, reason := c.collect(context.Background(), "sdb")
	if data != nil || !strings.Contains(reason, "permission denied") {
		t.Fatalf("权限错误应结构化: %+v %q", data, reason)
	}
}

// TestSmartCollectorSuccess：正常 ATA 输出直接返回数据。
func TestSmartCollectorSuccess(t *testing.T) {
	c := smartCollectorFixture("/usr/sbin/smartctl", "", func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return []byte(ataFixture), nil
	})
	data, reason := c.collect(context.Background(), "sda")
	if data == nil {
		t.Fatalf("应返回数据: %s", reason)
	}
	if data.Pending != 7 || data.Source != "smartctl-ata" {
		t.Fatalf("数据错误: %+v", data)
	}
}

// exitCodeErr 构造携带真实退出码的 *exec.ExitError（smartctl 位掩码判定用）。
func exitCodeErr(t *testing.T, code int) error {
	t.Helper()
	if code == 0 {
		return nil
	}
	return exec.Command("sh", "-c", fmt.Sprintf("exit %d", code)).Run()
}

// TestSmartCollectorStandbySkip（#122）：`smartctl -n standby` 遇休眠盘以
// 退出码 bit 6（=64）退出、无属性输出 → 按「跳过」返回 (nil, "")，
// 不产生 degraded reason。
func TestSmartCollectorStandbySkip(t *testing.T) {
	c := smartCollectorFixture("/usr/sbin/smartctl", "", func(_ context.Context, _ string, args ...string) ([]byte, error) {
		hasStandby := false
		for _, a := range args {
			if a == "-n" {
				hasStandby = true
			}
		}
		if !hasStandby {
			t.Fatal("smartctl 必须带 -n standby，避免唤醒休眠盘")
		}
		return []byte("Device is in STANDBY mode, skipping...\n"), exitCodeErr(t, 64)
	})
	data, reason := c.collect(context.Background(), "sda")
	if data != nil || reason != "" {
		t.Fatalf("休眠盘应跳过（nil, 空reason）: %+v %q", data, reason)
	}
}

// TestSmartCollectorDeviceOpenStillFailure（#122）：退出码 bit 1（=2，设备
// 打开失败，如 USB 桥不识别）不是低功耗跳过，必须如实上报 degraded reason。
func TestSmartCollectorDeviceOpenStillFailure(t *testing.T) {
	c := smartCollectorFixture("/usr/sbin/smartctl", "", func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return []byte("Unknown USB bridge\n"), exitCodeErr(t, 2)
	})
	data, reason := c.collect(context.Background(), "sda")
	if data != nil || !strings.Contains(reason, "usb bridge") {
		t.Fatalf("设备打开失败仍是失败: %+v %q", data, reason)
	}
}
