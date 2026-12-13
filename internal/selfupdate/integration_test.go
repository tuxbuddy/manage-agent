package selfupdate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestIntegration_UpgradeThenHealthyRestart 覆盖完整升级回路：
// 拉清单 → 下载 → 三重校验 → 替换 → 写 pending → supervisor 重新拉起 → 健康确认。
func TestIntegration_UpgradeThenHealthyRestart(t *testing.T) {
	f := newLoopFixture(t, "0.3.0", "valid")
	l := NewLoop(f.loopConfig(t, "0.2.0", nil), nil)

	if err := l.RunOnce(context.Background()); err != nil {
		t.Fatalf("upgrade round: %v", err)
	}
	cur, err := os.ReadFile(f.execPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(cur) != len(f.payload) {
		t.Fatalf("binary not replaced: len=%d want=%d", len(cur), len(f.payload))
	}

	// 模拟 supervisor 拉起新进程：启动期自愈判定为健康。
	res, err := Bootstrap(BootstrapConfig{
		Dir:             f.dir,
		CurrentVersion:  "0.3.0",
		MaxBootAttempts: 2,
		Swapper:         &Swapper{ExecPath: f.execPath, PrevPath: f.prevPath},
		Journal:         &Journal{Path: filepath.Join(f.dir, "journal.jsonl")},
		SelfCheck:       func(*Pending) error { return nil },
	})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if res.RolledBack {
		t.Fatalf("healthy restart must not roll back: %+v", res)
	}
	if res.Reason != "health_confirmed" {
		t.Fatalf("reason = %q, want health_confirmed", res.Reason)
	}

	store := &Store{Dir: f.dir}
	pending, err := store.LoadPending()
	if err != nil {
		t.Fatal(err)
	}
	if pending != nil {
		t.Fatalf("pending should be cleared after health confirmation: %+v", pending)
	}
	if _, err := os.Stat(store.SuccessPath()); err != nil {
		t.Fatalf("success.json missing: %v", err)
	}

	events := journalEvents(t, f.dir)
	if !hasEvent(events, EventSucceeded) {
		t.Fatalf("expected succeeded event, got %+v", events)
	}
}

// TestIntegration_UpgradeThenUnhealthyRestartRollsBack 覆盖回滚回路：
// 替换后新进程起不来 → 自动回到上一版本 → 熔断该版本 → 不再自动重试。
func TestIntegration_UpgradeThenUnhealthyRestartRollsBack(t *testing.T) {
	f := newLoopFixture(t, "0.3.0", "valid")
	l := NewLoop(f.loopConfig(t, "0.2.0", nil), nil)

	if err := l.RunOnce(context.Background()); err != nil {
		t.Fatalf("upgrade round: %v", err)
	}

	res, err := Bootstrap(BootstrapConfig{
		Dir:             f.dir,
		CurrentVersion:  "0.3.0",
		MaxBootAttempts: 2,
		Swapper:         &Swapper{ExecPath: f.execPath, PrevPath: f.prevPath},
		Journal:         &Journal{Path: filepath.Join(f.dir, "journal.jsonl")},
		SelfCheck:       func(*Pending) error { return errors.New("plugin load failed") },
	})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if !res.RolledBack {
		t.Fatalf("expected rollback, got %+v", res)
	}

	cur, err := os.ReadFile(f.execPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(cur) != "old-binary" {
		t.Fatalf("binary not rolled back: %q", cur)
	}

	store := &Store{Dir: f.dir}
	pending, err := store.LoadPending()
	if err != nil {
		t.Fatal(err)
	}
	if pending == nil || pending.State != PendingStateRolledBack {
		t.Fatalf("pending should be marked rolled_back: %+v", pending)
	}
	blocked, err := store.Blocked()
	if err != nil {
		t.Fatal(err)
	}
	if !blocked[BlockKey("0.3.0", pending.SHA256)] {
		t.Fatalf("expected the failed version to be blocked: %+v", blocked)
	}

	// 熔断之后，同一版本不得被再次选中。
	l2 := NewLoop(f.loopConfig(t, "0.2.0", nil), nil)
	if err := l2.RunOnce(context.Background()); err != nil {
		t.Fatalf("second round: %v", err)
	}
	cur, err = os.ReadFile(f.execPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(cur) != "old-binary" {
		t.Fatalf("blocked version must not be retried, binary = %q", cur)
	}

	events := journalEvents(t, f.dir)
	if !hasEvent(events, EventRolledBack) {
		t.Fatalf("expected rolled_back event, got %+v", events)
	}
}

// TestIntegration_BootstrapRecoversAfterRollback 确认回滚后的旧版本能正常启动，
// 且不会再次触发回滚（不会来回翻烧饼）。
func TestIntegration_BootstrapRecoversAfterRollback(t *testing.T) {
	f := newLoopFixture(t, "0.3.0", "valid")
	l := NewLoop(f.loopConfig(t, "0.2.0", nil), nil)
	if err := l.RunOnce(context.Background()); err != nil {
		t.Fatalf("upgrade round: %v", err)
	}

	store := &Store{Dir: f.dir}
	pending, err := store.LoadPending()
	if err != nil {
		t.Fatal(err)
	}
	if pending == nil {
		t.Fatal("expected pending record")
	}
	if err := store.MarkRolledBack(pending); err != nil {
		t.Fatal(err)
	}

	res, err := Bootstrap(BootstrapConfig{
		Dir:             f.dir,
		CurrentVersion:  "0.2.0",
		MaxBootAttempts: 2,
		Swapper:         &Swapper{ExecPath: f.execPath, PrevPath: f.prevPath},
		Journal:         &Journal{Path: filepath.Join(f.dir, "journal.jsonl")},
		SelfCheck:       func(*Pending) error { t.Fatal("self check must not run"); return nil },
	})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if res.RolledBack || res.Reason != "already_rolled_back" {
		t.Fatalf("unexpected result: %+v", res)
	}
}
