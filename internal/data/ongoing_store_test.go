// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package data

import (
	"path/filepath"
	"sync"
	"testing"
)

func newTestStore(t *testing.T) *OngoingStore {
	t.Helper()
	dir := t.TempDir()
	s, err := NewOngoingStore(filepath.Join(dir, "ongoing.db"))
	if err != nil {
		t.Fatalf("NewOngoingStore: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestOngoingStore_InsertAndGet(t *testing.T) {
	s := newTestStore(t)
	task := OngoingTask{TaskID: 1, DataID: 100, TotalSize: 2048, MD5: "abc", SourcePath: "/tmp/a"}
	if err := s.Upsert(task); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	got, ok, err := s.GetByDataID(100)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !ok {
		t.Fatalf("row not found")
	}
	if got.TaskID != 1 || got.DataID != 100 || got.TotalSize != 2048 || got.MD5 != "abc" || got.SourcePath != "/tmp/a" {
		t.Errorf("row mismatch: %+v", got)
	}
	if got.CreateTime == 0 {
		t.Errorf("create_time not defaulted")
	}
}

func TestOngoingStore_GetByDataIDMissing(t *testing.T) {
	s := newTestStore(t)
	_, ok, err := s.GetByDataID(42)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if ok {
		t.Errorf("expected not found")
	}
}

func TestOngoingStore_UpsertReplacesByTaskID(t *testing.T) {
	s := newTestStore(t)
	_ = s.Upsert(OngoingTask{TaskID: 1, DataID: 100, TotalSize: 100, MD5: "m", SourcePath: "/a"})
	// 用不同的 source_path 替换——总行数应保持为 1。
	_ = s.Upsert(OngoingTask{TaskID: 1, DataID: 100, TotalSize: 200, MD5: "m2", SourcePath: "/b"})
	rows, _ := s.All()
	if len(rows) != 1 {
		t.Errorf("row count = %d, want 1", len(rows))
	}
	if rows[0].SourcePath != "/b" || rows[0].TotalSize != 200 {
		t.Errorf("replace failed: %+v", rows[0])
	}
}

func TestOngoingStore_UpdateTaskID(t *testing.T) {
	s := newTestStore(t)
	_ = s.Upsert(OngoingTask{TaskID: 1234567890, DataID: 100, TotalSize: 1, MD5: "m", SourcePath: "/a"})
	if err := s.UpdateTaskID(1234567890, 777); err != nil {
		t.Fatalf("update: %v", err)
	}
	got, ok, _ := s.GetByDataID(100)
	if !ok {
		t.Fatalf("row lost after update")
	}
	if got.TaskID != 777 {
		t.Errorf("task_id = %d, want 777", got.TaskID)
	}
}

func TestOngoingStore_UpdateTaskID_DedupWhenTargetExists(t *testing.T) {
	s := newTestStore(t)
	_ = s.Upsert(OngoingTask{TaskID: 10, DataID: 100, TotalSize: 1, MD5: "m", SourcePath: "/a"})
	_ = s.Upsert(OngoingTask{TaskID: 20, DataID: 200, TotalSize: 1, MD5: "m", SourcePath: "/b"})
	// 请求把占位符 id=10 移到已存在的 id=20 上。
	if err := s.UpdateTaskID(10, 20); err != nil {
		t.Fatalf("update: %v", err)
	}
	rows, _ := s.All()
	if len(rows) != 1 {
		t.Errorf("expected dedup to 1 row, got %d", len(rows))
	}
	if rows[0].TaskID != 20 {
		t.Errorf("survivor task_id = %d, want 20", rows[0].TaskID)
	}
}

func TestOngoingStore_Delete(t *testing.T) {
	s := newTestStore(t)
	_ = s.Upsert(OngoingTask{TaskID: 42, DataID: 100, TotalSize: 1, MD5: "m", SourcePath: "/a"})
	if err := s.Delete(42); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if rows, _ := s.All(); len(rows) != 0 {
		t.Errorf("rows after delete = %d, want 0", len(rows))
	}
	// 删除不存在的行应当是 no-op。
	if err := s.Delete(42); err != nil {
		t.Errorf("delete missing: %v", err)
	}
}

func TestOngoingStore_AllOrdersByCreateTime(t *testing.T) {
	s := newTestStore(t)
	_ = s.Upsert(OngoingTask{TaskID: 2, DataID: 200, TotalSize: 1, MD5: "b", SourcePath: "/b", CreateTime: 20})
	_ = s.Upsert(OngoingTask{TaskID: 1, DataID: 100, TotalSize: 1, MD5: "a", SourcePath: "/a", CreateTime: 10})
	_ = s.Upsert(OngoingTask{TaskID: 3, DataID: 300, TotalSize: 1, MD5: "c", SourcePath: "/c", CreateTime: 30})
	rows, err := s.All()
	if err != nil {
		t.Fatalf("all: %v", err)
	}
	want := []uint64{1, 2, 3}
	for i, tk := range rows {
		if tk.TaskID != want[i] {
			t.Errorf("row[%d].TaskID = %d, want %d", i, tk.TaskID, want[i])
		}
	}
}

// TestOngoingStore_ConcurrentUpserts 验证数据库层面的锁语义：多个 goroutine
// 并发地各自 upsert 不同的行，全部应当成功。
func TestOngoingStore_ConcurrentUpserts(t *testing.T) {
	s := newTestStore(t)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(id uint64) {
			defer wg.Done()
			_ = s.Upsert(OngoingTask{TaskID: id, DataID: id * 10, TotalSize: 1, MD5: "x", SourcePath: "/x"})
		}(uint64(i + 1))
	}
	wg.Wait()

	rows, err := s.All()
	if err != nil {
		t.Fatalf("all: %v", err)
	}
	if len(rows) != 50 {
		t.Errorf("row count = %d, want 50", len(rows))
	}
}

// TestOngoingStore_ReopenPreservesData 验证崩溃恢复语义：通过一个
// *OngoingStore 实例写入的数据，对针对同一文件打开的另一个实例可见。
func TestOngoingStore_ReopenPreservesData(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "ongoing.db")

	s1, err := NewOngoingStore(dbPath)
	if err != nil {
		t.Fatalf("open 1: %v", err)
	}
	_ = s1.Upsert(OngoingTask{TaskID: 99, DataID: 9, TotalSize: 512, MD5: "abc", SourcePath: "/x"})
	_ = s1.Close()

	s2, err := NewOngoingStore(dbPath)
	if err != nil {
		t.Fatalf("open 2: %v", err)
	}
	defer s2.Close()
	got, ok, err := s2.GetByDataID(9)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !ok || got.TaskID != 99 {
		t.Errorf("reopened row = %+v, ok=%v", got, ok)
	}
}
