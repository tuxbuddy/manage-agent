package selfupdate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSwapper_BackupReplaceRollback(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "manage-agent")
	prevPath := filepath.Join(dir, "manage-agent.prev")
	staged := filepath.Join(dir, "staged.bin")

	if err := os.WriteFile(execPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("new-binary"), 0o600); err != nil {
		t.Fatal(err)
	}

	var unprotected, protected int
	s := &Swapper{
		ExecPath:  execPath,
		PrevPath:  prevPath,
		Unprotect: func(string) error { unprotected++; return nil },
		Protect:   func(string) error { protected++; return nil },
	}

	if err := s.Backup(); err != nil {
		t.Fatalf("backup: %v", err)
	}
	prev, err := os.ReadFile(prevPath)
	if err != nil || string(prev) != "old-binary" {
		t.Fatalf("backup content wrong: %v %q", err, prev)
	}

	if err := s.Replace(staged); err != nil {
		t.Fatalf("replace: %v", err)
	}
	cur, err := os.ReadFile(execPath)
	if err != nil || string(cur) != "new-binary" {
		t.Fatalf("replace content wrong: %v %q", err, cur)
	}
	st, err := os.Stat(execPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o755 {
		t.Fatalf("mode = %v, want 0755", st.Mode().Perm())
	}
	if unprotected == 0 || protected == 0 {
		t.Fatalf("expected write window to open and close, got %d/%d", unprotected, protected)
	}

	if err := s.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	cur, err = os.ReadFile(execPath)
	if err != nil || string(cur) != "old-binary" {
		t.Fatalf("rollback content wrong: %v %q", err, cur)
	}
}

func TestSwapper_RollbackWithoutBackup(t *testing.T) {
	dir := t.TempDir()
	s := &Swapper{ExecPath: filepath.Join(dir, "manage-agent"), PrevPath: filepath.Join(dir, "missing.prev")}
	if err := s.Rollback(); err == nil {
		t.Fatal("expected error when rollback point is missing")
	}
}
