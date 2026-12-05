// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitFoldersKeepsEarlierMkdirError(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0644); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	basePath := filepath.Join(blocker, "base")
	varPath := filepath.Join(dir, "var")

	err := initFolders(basePath, varPath)
	if err == nil {
		t.Fatal("expected basePath mkdir error")
	}
	if !strings.Contains(err.Error(), basePath) {
		t.Fatalf("expected error to mention failed base path %q, got %v", basePath, err)
	}
	if _, statErr := os.Stat(varPath); statErr != nil {
		t.Fatalf("expected later var path to be created, got %v", statErr)
	}
}
