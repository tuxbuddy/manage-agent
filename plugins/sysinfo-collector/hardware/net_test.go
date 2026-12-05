package hardware

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// 未安装 iproute2 的系统（PATH 里找不到 ip）退回 netlink 取地址，IPv4 在前、IPv6 在后
func TestGetIfaceIPs_FallsBackToNetlink(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	ips := getIfaceIPs("lo")
	if !slices.Contains(ips, "127.0.0.1/8") {
		t.Fatalf("getIfaceIPs(lo) = %v without iproute2, want it to contain 127.0.0.1/8", ips)
	}
	seenIPv6 := false
	for _, ip := range ips {
		if strings.Contains(ip, ":") {
			seenIPv6 = true
		} else if seenIPv6 {
			t.Fatalf("getIfaceIPs(lo) = %v: IPv4 address listed after an IPv6 address", ips)
		}
	}
}

func TestReadOneLine_NonExist(t *testing.T) {
	if got := readOneLine(filepath.Join(t.TempDir(), "no-such")); got != "" {
		t.Errorf("missing file: got %q, want empty", got)
	}
}

func TestReadOneLine_TrimsAndOnlyFirstLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.txt")
	content := "  first-line  \nsecond-line\nthird"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := readOneLine(path)
	if got != "first-line" {
		t.Errorf("got %q, want %q", got, "first-line")
	}
}

func TestReadOneLine_EmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(path, []byte{}, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := readOneLine(path)
	if got != "" {
		t.Errorf("empty file: got %q, want empty", got)
	}
}

func TestReadUint64(t *testing.T) {
	dir := t.TempDir()

	// 合法数字
	okPath := filepath.Join(dir, "num.txt")
	if err := os.WriteFile(okPath, []byte("12345\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := readUint64(okPath); got != 12345 {
		t.Errorf("readUint64 num = %d, want 12345", got)
	}

	// 非法数字
	badPath := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(badPath, []byte("not_a_number"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := readUint64(badPath); got != 0 {
		t.Errorf("readUint64 bad = %d, want 0", got)
	}

	// 文件不存在
	if got := readUint64(filepath.Join(dir, "missing")); got != 0 {
		t.Errorf("readUint64 missing = %d, want 0", got)
	}
}
