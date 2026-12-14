package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// readTestdata 读取 testdata 样本文件（provenance 见 testdata/README.md）。
func readTestdata(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("读取样本 %s: %v", name, err)
	}
	return string(raw)
}

// kmsgReader 把样本内容按 kmsg 读端语义供出：读尽后返回 EAGAIN
// （O_NONBLOCK 追平语义，与 scanKmsgRead 的真实读端一致）。
func kmsgReader(content string) func([]byte) (int, error) {
	data := content
	return func(buf []byte) (int, error) {
		if len(data) == 0 {
			return 0, syscall.EAGAIN
		}
		n := copy(buf, data)
		data = data[n:]
		return n, nil
	}
}

// TestFixtureSmartctlATADegraded：ATA 劣化样本（重分配 103 / 待处理 8 /
// 不可修复 2，量级取 #44 真实案例）。
func TestFixtureSmartctlATADegraded(t *testing.T) {
	data, ok := parseSmartctl(readTestdata(t, "smartctl_ata_degraded.out"))
	if !ok {
		t.Fatal("ATA 劣化样本应可解析")
	}
	if data.Source != "smartctl-ata" {
		t.Fatalf("Source = %q", data.Source)
	}
	if data.Reallocated != 103 || data.Pending != 8 || data.Uncorrectable != 2 {
		t.Fatalf("三要素 = %d/%d/%d, want 103/8/2",
			data.Reallocated, data.Pending, data.Uncorrectable)
	}
}

// TestFixtureSmartctlNVDegraded：NVMe 劣化样本（寿命 91% / 介质错误 17 /
// Critical Warning 0x04）。
func TestFixtureSmartctlNVDegraded(t *testing.T) {
	data, ok := parseSmartctl(readTestdata(t, "smartctl_nvme_degraded.out"))
	if !ok {
		t.Fatal("NVMe 劣化样本应可解析")
	}
	if data.Source != "smartctl-nvme" {
		t.Fatalf("Source = %q", data.Source)
	}
	if data.CriticalWarning != 4 || data.PercentageUsed != 91 || data.MediaErrors != 17 {
		t.Fatalf("NVMe 项 = cw%v/pu%v/me%v, want 4/91/17",
			data.CriticalWarning, data.PercentageUsed, data.MediaErrors)
	}
}

// TestFixtureNvmeCliDegraded：nvme-cli smart-log 同批劣化样本。
func TestFixtureNvmeCliDegraded(t *testing.T) {
	data, ok := parseNvmeCli(readTestdata(t, "nvme_smart_log_degraded.out"))
	if !ok {
		t.Fatal("nvme smart-log 样本应可解析")
	}
	if data.Source != "nvme-cli" {
		t.Fatalf("Source = %q", data.Source)
	}
	if data.CriticalWarning != 4 || data.PercentageUsed != 91 || data.MediaErrors != 17 {
		t.Fatalf("nvme-cli 项 = cw%v/pu%v/me%v, want 4/91/17",
			data.CriticalWarning, data.PercentageUsed, data.MediaErrors)
	}
}

// TestFixtureUSBBridgeUnavailable：USB 桥接 SMART 不可达（#44 真实场景）→
// 结构化原因，不伪造读数。
func TestFixtureUSBBridgeUnavailable(t *testing.T) {
	out := readTestdata(t, "smartctl_usb_bridge_unavailable.out")
	sc := &smartCollector{
		smartctl: "smartctl",
		run: func(context.Context, string, ...string) ([]byte, error) {
			return []byte(out), nil
		},
	}
	sd, reason := sc.collect(context.Background(), "sdb")
	if sd != nil {
		t.Fatalf("桥接盘不应解析出 SMART 数据: %+v", sd)
	}
	if !strings.Contains(reason, "unknown usb bridge") {
		t.Fatalf("reason = %q", reason)
	}
}

// TestFixtureKmsgIOErrors：kmsg 劣化样本——4 条 blk I/O error + 1 条
// Buffer I/O error 计数，EXT4/USB 非目标行被过滤；sda 归属含分区行。
func TestFixtureKmsgIOErrors(t *testing.T) {
	scan := scanKmsgRead(0, kmsgReader(readTestdata(t, "kmsg_io_error.txt")))
	if !scan.Available {
		t.Fatalf("样本扫描应可用: %+v", scan)
	}
	if scan.Total != 5 {
		t.Fatalf("窗口错误数 = %d, want 5", scan.Total)
	}
	if scan.ByDev["sda"] != 3 || scan.ByDev["sda1"] != 1 || scan.ByDev["nvme0n1"] != 1 {
		t.Fatalf("ByDev = %+v", scan.ByDev)
	}
	if got := kmsgErrorsForDisk(scan, "sda"); got != 4 {
		t.Fatalf("sda 归属错误数 = %d, want 4（3 整盘 + 1 分区）", got)
	}
	if got := kmsgErrorsForDisk(scan, "nvme0n1"); got != 1 {
		t.Fatalf("nvme0n1 归属错误数 = %d, want 1", got)
	}
	// 过滤断言：EXT4-fs / USB disconnect 行不计入（Total=5 已蕴含，
	// 这里显式钉住非目标行的语义）。
	for _, s := range scan.Samples {
		if strings.Contains(s, "EXT4-fs") || strings.Contains(s, "USB disconnect") {
			t.Fatalf("非 I/O 错误行混入样本: %s", s)
		}
	}
}
