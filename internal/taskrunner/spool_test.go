// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package taskrunner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSpool_PersistAndReplay_HappyPath 落盘一条 report → Replay 用一个
// 捕获 sender 读回 → 文件被删。
func TestSpool_PersistAndReplay_HappyPath(t *testing.T) {
	dir := t.TempDir()
	s, err := NewReportSpool(dir, nil)
	if err != nil {
		t.Fatalf("NewReportSpool: %v", err)
	}
	rpt := Report{Status: StatusSuccess, ExitCode: 0, OutputPreview: "hi"}
	path, err := s.Persist("t-1", 42, rpt)
	if err != nil {
		t.Fatalf("Persist: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file should exist: %v", err)
	}

	var got []Report
	ok, fail, err := s.Replay(context.Background(),
		func(_ context.Context, taskID string, agentID uint64, r Report) error {
			if taskID != "t-1" || agentID != 42 {
				t.Fatalf("unexpected target: task=%q agent=%d", taskID, agentID)
			}
			got = append(got, r)
			return nil
		})
	if err != nil || ok != 1 || fail != 0 {
		t.Fatalf("replay: ok=%d fail=%d err=%v", ok, fail, err)
	}
	if len(got) != 1 || got[0].OutputPreview != "hi" {
		t.Fatalf("got = %+v", got)
	}
	// 文件应已删除。
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("file should be removed after replay, err=%v", err)
	}
}

// TestSpool_ReplayPreservesOrder 多条 Persist 间隔纳秒级；Replay 必须按
// 保存时间升序送给 sender。
func TestSpool_ReplayPreservesOrder(t *testing.T) {
	s, _ := NewReportSpool(t.TempDir(), nil)
	for i := 0; i < 5; i++ {
		if _, err := s.Persist("task", uint64(i), Report{Status: StatusSuccess}); err != nil {
			t.Fatalf("persist: %v", err)
		}
	}
	var seenAgents []uint64
	ok, _, err := s.Replay(context.Background(),
		func(_ context.Context, _ string, agentID uint64, _ Report) error {
			seenAgents = append(seenAgents, agentID)
			return nil
		})
	if err != nil || ok != 5 {
		t.Fatalf("replay ok=%d err=%v", ok, err)
	}
	for i, a := range seenAgents {
		if int(a) != i {
			t.Fatalf("order broken at idx %d: %v", i, seenAgents)
		}
	}
}

// TestSpool_SendFailKeepsFile 发送失败的文件应保留在盘上，fail 计数 +1。
func TestSpool_SendFailKeepsFile(t *testing.T) {
	s, _ := NewReportSpool(t.TempDir(), nil)
	_, _ = s.Persist("task", 1, Report{Status: StatusSuccess})
	sendErr := errors.New("transport down")
	ok, fail, err := s.Replay(context.Background(),
		func(context.Context, string, uint64, Report) error { return sendErr })
	if ok != 0 || fail != 1 {
		t.Fatalf("ok=%d fail=%d", ok, fail)
	}
	if !errors.Is(err, sendErr) {
		t.Fatalf("err should be sendErr, got %v", err)
	}
	// 文件仍在。
	entries, _ := os.ReadDir(s.dir)
	jsonCount := 0
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			jsonCount++
		}
	}
	if jsonCount != 1 {
		t.Fatalf("json files = %d, want 1", jsonCount)
	}
}

// TestSpool_CorruptFileQuarantined 坏 JSON 应被挪到 .corrupt，不阻塞后续。
func TestSpool_CorruptFileQuarantined(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "00000000000000_bad_0_zz.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0644); err != nil {
		t.Fatalf("write bad: %v", err)
	}
	s, _ := NewReportSpool(dir, nil)
	// 同时写一条好的。
	_, _ = s.Persist("good", 7, Report{Status: StatusSuccess})
	var okCount int
	_, fail, _ := s.Replay(context.Background(),
		func(context.Context, string, uint64, Report) error {
			okCount++
			return nil
		})
	if okCount != 1 {
		t.Fatalf("good record not delivered: %d", okCount)
	}
	if fail != 1 {
		t.Fatalf("bad record not counted as fail: %d", fail)
	}
	if _, err := os.Stat(bad + ".corrupt"); err != nil {
		t.Fatalf("expected .corrupt: %v", err)
	}
}

// TestSpool_DirCreatedOnInit 即使 dir 不存在，NewReportSpool 也应 mkdir。
func TestSpool_DirCreatedOnInit(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "a", "b", "c")
	if _, err := NewReportSpool(nested, nil); err != nil {
		t.Fatalf("init: %v", err)
	}
	if info, err := os.Stat(nested); err != nil || !info.IsDir() {
		t.Fatalf("nested dir not created: %v", err)
	}
}

// TestSpool_PersistTwiceAndReplayBoth 同 (task, agent) 连续写两次应各生
// 成独立文件并 Replay 两次（task-manager 侧由幂等约束去重）。
func TestSpool_PersistTwiceAndReplayBoth(t *testing.T) {
	s, _ := NewReportSpool(t.TempDir(), nil)
	_, _ = s.Persist("t", 1, Report{Status: StatusSuccess, OutputPreview: "a"})
	_, _ = s.Persist("t", 1, Report{Status: StatusSuccess, OutputPreview: "b"})
	var outs []string
	ok, _, _ := s.Replay(context.Background(),
		func(_ context.Context, _ string, _ uint64, r Report) error {
			outs = append(outs, r.OutputPreview)
			return nil
		})
	if ok != 2 || len(outs) != 2 {
		t.Fatalf("expected 2 records; ok=%d outs=%v", ok, outs)
	}
}

// TestSpool_NilDirRejected 空 dir 参数应直接 error。
func TestSpool_NilDirRejected(t *testing.T) {
	if _, err := NewReportSpool("", nil); err == nil {
		t.Fatal("expected error on empty dir")
	}
}
