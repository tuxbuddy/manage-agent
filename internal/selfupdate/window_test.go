package selfupdate

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestDirImmutable(t *testing.T) {
	dir := t.TempDir()
	if DirImmutable(dir) {
		t.Fatal("a fresh temp dir must not be immutable")
	}
	// 不存在的目录：lsattr 报错，按「没有不可变位」处理（不 panic、不误判）。
	if DirImmutable(filepath.Join(dir, "missing")) {
		t.Fatal("a missing dir must not be reported immutable")
	}
}

func TestWithWriteWindow_RunsFnOnPlainDir(t *testing.T) {
	called := false
	if err := WithWriteWindow(t.TempDir(), nil, func() error { called = true; return nil }); err != nil {
		t.Fatalf("with window: %v", err)
	}
	if !called {
		t.Fatal("fn must run")
	}
}

func TestWithWriteWindow_PropagatesFnError(t *testing.T) {
	sentinel := errors.New("boom")
	err := WithWriteWindow(t.TempDir(), nil, func() error { return sentinel })
	if !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want sentinel", err)
	}
}
