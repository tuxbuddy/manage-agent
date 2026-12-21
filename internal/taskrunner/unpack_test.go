package taskrunner

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// buildTarGz 构建一个内存 tar.gz 测试夹具。entries 的 key 既可以是
// 纯文件名，也可以带 "/" 的相对路径；value 是文件内容。
// name 若以 "/" 结尾则视为目录 entry。
func buildTarGz(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range entries {
		hdr := &tar.Header{Name: name, Mode: 0644}
		if strings.HasSuffix(name, "/") {
			hdr.Typeflag = tar.TypeDir
			hdr.Mode = 0755
		} else {
			hdr.Typeflag = tar.TypeReg
			hdr.Size = int64(len(content))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar header: %v", err)
		}
		if hdr.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(content)); err != nil {
				t.Fatalf("tar write: %v", err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

// writeTarGz 把 buildTarGz 产出的字节写到临时文件并返回路径。
func writeTarGz(t *testing.T, data []byte) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "artifact-*.tar.gz")
	if err != nil {
		t.Fatalf("tmpfile: %v", err)
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		t.Fatalf("write: %v", err)
	}
	return f.Name()
}

// TestUnpackTarGz_HappyPath 解压一个含 run.sh + sub/inner 的常规包。
func TestUnpackTarGz_HappyPath(t *testing.T) {
	archive := buildTarGz(t, map[string]string{
		"run.sh":        "#!/bin/sh\necho hi\n",
		"sub/":          "",
		"sub/inner.txt": "payload",
	})
	src := writeTarGz(t, archive)
	dst := t.TempDir()

	if err := unpackTarGz(src, dst); err != nil {
		t.Fatalf("unpack err: %v", err)
	}
	if data, _ := os.ReadFile(filepath.Join(dst, "run.sh")); string(data) != "#!/bin/sh\necho hi\n" {
		t.Fatalf("run.sh content unexpected: %q", data)
	}
	if data, _ := os.ReadFile(filepath.Join(dst, "sub/inner.txt")); string(data) != "payload" {
		t.Fatalf("inner.txt content unexpected: %q", data)
	}
}

// TestUnpackTarGz_RejectsDotDot 覆盖 spec "path traversal" 要求。
func TestUnpackTarGz_RejectsDotDot(t *testing.T) {
	archive := buildTarGz(t, map[string]string{
		"../evil.sh": "#!/bin/sh\n",
	})
	src := writeTarGz(t, archive)
	dst := t.TempDir()

	err := unpackTarGz(src, dst)
	if err == nil {
		t.Fatal("expected path traversal error")
	}
	if !strings.Contains(err.Error(), "path traversal") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestUnpackTarGz_RejectsAbsPath 验证绝对路径 entry 也被拒绝。
func TestUnpackTarGz_RejectsAbsPath(t *testing.T) {
	archive := buildTarGz(t, map[string]string{
		"/etc/passwd": "gotcha",
	})
	src := writeTarGz(t, archive)
	dst := t.TempDir()

	err := unpackTarGz(src, dst)
	if err == nil {
		t.Fatal("expected path traversal error")
	}
	if !strings.Contains(err.Error(), "path traversal") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestUnpackTarGz_CorruptedArchive 覆盖损坏包被判为 E_UNPACK 的路径。
func TestUnpackTarGz_CorruptedArchive(t *testing.T) {
	src := writeTarGz(t, []byte("not a gzip stream"))
	dst := t.TempDir()
	err := unpackTarGz(src, dst)
	if err == nil {
		t.Fatal("expected error on corrupted archive")
	}
}

// TestUnpackBoundsRejectArchiveBomb 解包总字节 / 条目上限：超出即拒绝，
// 不再无限制写满宿主磁盘。
func TestUnpackBoundsRejectArchiveBomb(t *testing.T) {
	archive := buildTarGz(t, map[string]string{
		"a.txt": "0123456789",
		"b.txt": "0123456789",
		"c.txt": "0123456789",
	})
	src := writeTarGz(t, archive)
	if err := unpackTarGzBounded(src, t.TempDir(), 10, 100); err == nil ||
		!strings.Contains(err.Error(), "unpack limit exceeded") {
		t.Fatalf("byte limit err = %v, want unpack limit exceeded", err)
	}
	if err := unpackTarGzBounded(src, t.TempDir(), 1024, 2); err == nil ||
		!strings.Contains(err.Error(), "unpack limit exceeded") {
		t.Fatalf("entry limit err = %v, want unpack limit exceeded", err)
	}
	// 上限内正常解包。
	dst := t.TempDir()
	if err := unpackTarGzBounded(src, dst, 1024, 3); err != nil {
		t.Fatalf("within limits unpack: %v", err)
	}
}

// TestUnpackZipBoundsRejectArchiveBomb zip 按实际解压字节计数（不信任头声明）。
func TestUnpackZipBoundsRejectArchiveBomb(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range []string{"a.txt", "b.txt"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create: %v", err)
		}
		if _, err := w.Write([]byte("0123456789")); err != nil {
			t.Fatalf("zip write: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	src := filepath.Join(t.TempDir(), "bomb.zip")
	if err := os.WriteFile(src, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write zip: %v", err)
	}
	if err := unpackZipBounded(src, t.TempDir(), 10, 100); err == nil ||
		!strings.Contains(err.Error(), "unpack limit exceeded") {
		t.Fatalf("zip byte limit err = %v, want unpack limit exceeded", err)
	}
	if err := unpackZipBounded(src, t.TempDir(), 1024, 1); err == nil ||
		!strings.Contains(err.Error(), "unpack limit exceeded") {
		t.Fatalf("zip entry limit err = %v, want unpack limit exceeded", err)
	}
}
