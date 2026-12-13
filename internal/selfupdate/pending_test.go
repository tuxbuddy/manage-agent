package selfupdate

import (
	"os"
	"path/filepath"
	"testing"
)

func newTestSwapper(t *testing.T) (*Swapper, string) {
	t.Helper()
	dir := t.TempDir()
	execPath := filepath.Join(dir, "manage-agent")
	prevPath := filepath.Join(dir, "manage-agent.prev")
	if err := os.WriteFile(execPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prevPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &Swapper{ExecPath: execPath, PrevPath: prevPath}, execPath
}

func TestBootstrap_NoPending(t *testing.T) {
	store := &Store{Dir: t.TempDir()}
	res, err := Bootstrap(BootstrapConfig{Dir: store.Dir})
	if err != nil {
		t.Fatal(err)
	}
	if res.RolledBack || res.Reason != "no_pending" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestBootstrap_HealthConfirmed(t *testing.T) {
	store := &Store{Dir: t.TempDir()}
	swapper, _ := newTestSwapper(t)
	p := &Pending{FromVersion: "0.2.0", ToVersion: "0.3.0", SHA256: "abc", State: PendingStatePending}
	if err := store.SavePending(p); err != nil {
		t.Fatal(err)
	}

	called := 0
	res, err := Bootstrap(BootstrapConfig{
		Dir:             store.Dir,
		CurrentVersion:  "0.3.0",
		MaxBootAttempts: 2,
		Swapper:         swapper,
		SelfCheck:       func(*Pending) error { called++; return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.RolledBack || res.Reason != "health_confirmed" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if called != 1 {
		t.Fatalf("self check calls = %d, want 1", called)
	}
	loaded, err := store.LoadPending()
	if err != nil {
		t.Fatal(err)
	}
	if loaded != nil {
		t.Fatalf("pending should be removed after success, got %+v", loaded)
	}
	if _, err := os.Stat(store.SuccessPath()); err != nil {
		t.Fatalf("success.json missing: %v", err)
	}
}

func TestBootstrap_SelfCheckFailedRollsBack(t *testing.T) {
	store := &Store{Dir: t.TempDir()}
	swapper, execPath := newTestSwapper(t)
	// 模拟"新二进制已就位"：当前文件是新版本，回滚点是旧版本。
	if err := os.WriteFile(execPath, []byte("new-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := &Pending{FromVersion: "0.2.0", ToVersion: "0.3.0", SHA256: "abc", State: PendingStatePending}
	if err := store.SavePending(p); err != nil {
		t.Fatal(err)
	}

	res, err := Bootstrap(BootstrapConfig{
		Dir:             store.Dir,
		CurrentVersion:  "0.3.0",
		MaxBootAttempts: 2,
		Swapper:         swapper,
		SelfCheck:       func(*Pending) error { return os.ErrInvalid },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.RolledBack {
		t.Fatalf("expected rollback, got %+v", res)
	}
	cur, err := os.ReadFile(execPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(cur) != "old-binary" {
		t.Fatalf("binary not rolled back: %q", cur)
	}
	loaded, err := store.LoadPending()
	if err != nil {
		t.Fatal(err)
	}
	if loaded == nil || loaded.State != PendingStateRolledBack {
		t.Fatalf("pending should be marked rolled_back, got %+v", loaded)
	}
	blocked, err := store.Blocked()
	if err != nil {
		t.Fatal(err)
	}
	if !blocked[BlockKey("0.3.0", "abc")] {
		t.Fatalf("expected blocked entry, got %+v", blocked)
	}
}

func TestBootstrap_CrashLoopRollsBack(t *testing.T) {
	store := &Store{Dir: t.TempDir()}
	swapper, execPath := newTestSwapper(t)
	if err := os.WriteFile(execPath, []byte("new-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := &Pending{FromVersion: "0.2.0", ToVersion: "0.3.0", SHA256: "abc", State: PendingStatePending, Attempts: 1}
	if err := store.SavePending(p); err != nil {
		t.Fatal(err)
	}

	called := 0
	res, err := Bootstrap(BootstrapConfig{
		Dir:             store.Dir,
		MaxBootAttempts: 2,
		Swapper:         swapper,
		SelfCheck:       func(*Pending) error { called++; return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.RolledBack {
		t.Fatalf("expected rollback on crash loop, got %+v", res)
	}
	if called != 0 {
		t.Fatalf("self check must not run on crash-loop path, calls = %d", called)
	}
}

func TestBootstrap_AlreadyRolledBackIsNoop(t *testing.T) {
	store := &Store{Dir: t.TempDir()}
	swapper, _ := newTestSwapper(t)
	p := &Pending{FromVersion: "0.2.0", ToVersion: "0.3.0", SHA256: "abc", State: PendingStateRolledBack, Attempts: 3}
	if err := store.SavePending(p); err != nil {
		t.Fatal(err)
	}

	res, err := Bootstrap(BootstrapConfig{Dir: store.Dir, Swapper: swapper,
		SelfCheck: func(*Pending) error { t.Fatal("self check must not run"); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if res.RolledBack || res.Reason != "already_rolled_back" {
		t.Fatalf("unexpected result: %+v", res)
	}
}
