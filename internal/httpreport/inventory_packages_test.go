package httpreport

import (
	"os"
	"path/filepath"
	"testing"
)

// TestParsePatchLines 验证内核包筛选与补丁记录生成。
func TestParsePatchLines(t *testing.T) {
	// 取自 Kylin V10 实机的 rpm -qa --qf "%{NAME}|%{VERSION}-%{RELEASE}" 输出形态：
	// kernel-headers / kernel-devel 属头文件与开发包，不应计入补丁。
	raw := `kernel|6.6.0-19.0.v2410.ky11
kernel-core|6.6.0-19.0.v2410.ky11
kernel-modules|6.6.0-19.0.v2410.ky11
kernel-headers|6.6.0-19.0.v2410.ky11
kernel-devel|6.6.0-19.0.v2410.ky11
glibc|2.28-1
kernel-tools|6.6.0-19.0.v2410.ky11`

	got := parsePatchLines(raw)
	want := []InventoryPatch{
		{Kernel: "6.6.0-19.0.v2410.ky11", Name: "kernel", Status: "installed"},
		{Kernel: "6.6.0-19.0.v2410.ky11", Name: "kernel-core", Status: "installed"},
		{Kernel: "6.6.0-19.0.v2410.ky11", Name: "kernel-modules", Status: "installed"},
		{Kernel: "6.6.0-19.0.v2410.ky11", Name: "kernel-tools", Status: "installed"},
	}
	if len(got) != len(want) {
		t.Fatalf("patch count = %d, want %d (got %+v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("patch[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// TestParsePatchLinesMultiVersion 验证同一台机器上多个内核版本并存时都会被记录。
func TestParsePatchLinesMultiVersion(t *testing.T) {
	raw := `kernel|4.19.90-89.11.v2401.ky10
kernel-core|4.19.90-89.11.v2401.ky10
kernel|4.19.90-89.23.v2401.ky10
kernel-core|4.19.90-89.23.v2401.ky10`

	got := parsePatchLines(raw)
	if len(got) != 4 {
		t.Fatalf("patch count = %d, want 4 (got %+v)", len(got), got)
	}
	// 按 Kernel 升序、再按 Name 升序。
	if got[0].Kernel != "4.19.90-89.11.v2401.ky10" || got[0].Name != "kernel" {
		t.Fatalf("got[0] = %+v", got[0])
	}
	if got[2].Kernel != "4.19.90-89.23.v2401.ky10" {
		t.Fatalf("got[2] = %+v", got[2])
	}
}

// TestParsePatchLinesEmpty 验证无内核包时返回空而非编数据。
func TestParsePatchLinesEmpty(t *testing.T) {
	if got := parsePatchLines("glibc|2.28-1\nbash|5.1-1\n"); len(got) != 0 {
		t.Fatalf("expect empty patches, got %+v", got)
	}
	if got := parsePatchLines(""); len(got) != 0 {
		t.Fatalf("expect empty patches for empty input, got %+v", got)
	}
}

// TestParsePatchLinesDebianStyle 验证 Debian 系（linux-image-*）不会被误判为内核补丁。
//
// Debian 的内核包名不以 kernel 开头，按设计不提供补丁记录，保持为空而不是编数据。
func TestParsePatchLinesDebianStyle(t *testing.T) {
	raw := "linux-image-6.1.0-27-amd64|6.1.0-27\n" +
		"linux-headers-6.1.0-27-amd64|6.1.0-27\n"
	if got := parsePatchLines(raw); len(got) != 0 {
		t.Fatalf("expect no patches for debian-style packages, got %+v", got)
	}
}

// TestBareMetalCollectPatches 验证裸机部署（无 OCM_HOST_ROOT）的补丁采集路径。
//
// 修复前 collectPatches 在 OCM_HOST_ROOT 为空时直接返回 nil，裸机 / systemd 部署的
// agent 因此永远采不到补丁——而 collectPackages 早有本机 rpm 回退。本用例用临时目录里
// 的假 rpm 验证：只要能通过 PATH 找到 rpm，就应解析出内核补丁。
func TestBareMetalCollectPatches(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "rpm")
	script := "#!/bin/sh\n" +
		"printf \"kernel|6.6.0-19.0.v2410.ky11\\n\"\n" +
		"printf \"kernel-core|6.6.0-19.0.v2410.ky11\\n\"\n" +
		"printf \"kernel-headers|6.6.0-19.0.v2410.ky11\\n\"\n" +
		"printf \"glibc|2.28-1\\n\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("OCM_HOST_ROOT", "")

	got := collectPatches()
	if len(got) != 2 {
		t.Fatalf("expect 2 patches from local rpm, got %d (%+v)", len(got), got)
	}
	if got[0].Name != "kernel" || got[0].Kernel != "6.6.0-19.0.v2410.ky11" {
		t.Fatalf("got[0] = %+v", got[0])
	}
	if got[1].Name != "kernel-core" {
		t.Fatalf("got[1] = %+v", got[1])
	}
}

// TestBareMetalNoRpm 验证裸机没有 rpm 时返回 nil，而不是 panic 或编数据。
func TestBareMetalNoRpm(t *testing.T) {
	t.Setenv("OCM_HOST_ROOT", "")
	t.Setenv("PATH", t.TempDir())
	if got := collectPatches(); got != nil {
		t.Fatalf("expect nil patches when no rpm, got %+v", got)
	}
}
