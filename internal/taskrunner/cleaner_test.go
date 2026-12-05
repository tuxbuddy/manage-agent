// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package taskrunner

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestCleaner_RemovesExpired 过期目录应被删除，未过期的保留。
func TestCleaner_RemovesExpired(t *testing.T) {
	root := t.TempDir()
	// 两个子目录：old 的 mtime 设为 2 小时前；fresh 用 now。
	old := filepath.Join(root, "old")
	fresh := filepath.Join(root, "fresh")
	for _, d := range []string{old, fresh} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatalf("chtimes: %v", err)
	}

	c := NewWorkDirCleaner(root, time.Hour, time.Minute, nil)
	removed, err := c.SweepOnce()
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("old should be gone, err=%v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("fresh should still exist, err=%v", err)
	}
}

// TestCleaner_SkipsFilesOnlyDirs 根目录下的普通文件应被跳过，只扫目录。
func TestCleaner_SkipsFilesOnlyDirs(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "readme.txt")
	if err := os.WriteFile(file, []byte("hi"), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	past := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(file, past, past)

	c := NewWorkDirCleaner(root, time.Hour, time.Minute, nil)
	removed, err := c.SweepOnce()
	if err != nil || removed != 0 {
		t.Fatalf("removed=%d err=%v; want 0/nil", removed, err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("regular file should not be touched: %v", err)
	}
}

// TestCleaner_TasksDirMissing 根目录不存在时不报错，removed=0。
func TestCleaner_TasksDirMissing(t *testing.T) {
	c := NewWorkDirCleaner("/nonexistent/path/ocm-tasks", time.Hour, 0, nil)
	removed, err := c.SweepOnce()
	if err != nil {
		t.Fatalf("should swallow ENOENT, err=%v", err)
	}
	if removed != 0 {
		t.Fatalf("removed=%d", removed)
	}
}

// TestCleaner_DefaultIntervalRespectsMinimum ttl=5m 时 interval 应至少 1m。
func TestCleaner_DefaultIntervalRespectsMinimum(t *testing.T) {
	c := NewWorkDirCleaner(t.TempDir(), 5*time.Minute, 0, nil)
	if c.interval < time.Minute {
		t.Fatalf("interval = %v, want >= 1m", c.interval)
	}
}
