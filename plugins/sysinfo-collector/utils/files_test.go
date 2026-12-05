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
		t.Errorf("existing file should be reported as existing")
	}
	if IsFileExist(filepath.Join(dir, "missing.txt")) {
		t.Errorf("missing path should not be reported as existing")
	}
	// 目录也算存在
	if !IsFileExist(dir) {
		t.Errorf("directory should be reported as existing")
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
