package utils

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsFileExist(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(existing, []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	if !IsFileExist(existing) {
		t.Errorf("expected existing path to be reported as existing")
	}
	if IsFileExist(filepath.Join(dir, "missing.txt")) {
		t.Errorf("expected missing path to be reported as not existing")
	}
	// 目录也算"存在"
	if !IsFileExist(dir) {
		t.Errorf("directory should also be reported as existing")
	}
}

func TestIsDir(t *testing.T) {
	dir := t.TempDir()
	if !IsDir(dir) {
		t.Errorf("dir should be detected as directory")
	}

	file := filepath.Join(dir, "f.txt")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if IsDir(file) {
		t.Errorf("regular file should not be detected as directory")
	}

	if IsDir(filepath.Join(dir, "no-such")) {
		t.Errorf("missing path should not be detected as directory")
	}
}

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "read.txt")
	want := "hello 中文"
	if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if got != want {
		t.Errorf("ReadFile content = %q, want %q", got, want)
	}

	if _, err := ReadFile(filepath.Join(dir, "missing")); err == nil {
		t.Errorf("ReadFile missing path should error")
	}
}

func TestReadFileWithDefaultRet(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v.txt")
	if err := os.WriteFile(path, []byte("ok"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	ok, content, err := ReadFileWithDefaultRet(path, "default")
	if !ok || err != nil || content != "ok" {
		t.Errorf("read existing: ok=%v err=%v content=%q", ok, err, content)
	}

	ok, content, err = ReadFileWithDefaultRet(filepath.Join(dir, "missing"), "default")
	if ok {
		t.Errorf("ok should be false for missing file")
	}
	if err == nil {
		t.Errorf("err should not be nil for missing file")
	}
	if content != "default" {
		t.Errorf("content should be default, got %q", content)
	}
}
