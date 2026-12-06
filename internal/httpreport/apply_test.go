package httpreport

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyRepositoryWritesAllowedFiles(t *testing.T) {
	root := t.TempDir()
	config := NodeConfig{
		Files: []NodeConfigFile{
			{Path: "/etc/yum.repos.d/manage-repo-3.repo", Content: "[manage-repo-3]\n", Mode: "0644"},
			{Path: "/etc/pki/rpm-gpg/RPM-GPG-KEY-x", Content: "key", Mode: "0600"},
		},
		Commands: []string{"dnf makecache"},
	}
	if err := ApplyRepository(context.Background(), root, false, config); err != nil {
		t.Fatalf("apply: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, "etc", "yum.repos.d", "manage-repo-3.repo"))
	if err != nil || string(data) != "[manage-repo-3]\n" {
		t.Fatalf("repo file = %q err %v", data, err)
	}
	info, err := os.Stat(filepath.Join(root, "etc", "pki", "rpm-gpg", "RPM-GPG-KEY-x"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v err %v", info, err)
	}
}

func TestApplyRepositoryRejectsUnsafePaths(t *testing.T) {
	root := t.TempDir()
	cases := []string{
		"/etc/yum.repos.d/../../passwd",
		"/etc/passwd",
		"etc/yum.repos.d/relative.repo",
		"/etc/yum.repos.d/../shadow",
	}
	for _, path := range cases {
		err := ApplyRepository(context.Background(), root, false, NodeConfig{
			Files: []NodeConfigFile{{Path: path, Content: "x"}},
		})
		if err == nil {
			t.Fatalf("unsafe path %q accepted", path)
		}
	}
}

func TestApplyRepositoryRejectsUnknownCommand(t *testing.T) {
	root := t.TempDir()
	err := ApplyRepository(context.Background(), root, true, NodeConfig{
		Files:    []NodeConfigFile{{Path: "/etc/yum.repos.d/x.repo", Content: "x"}},
		Commands: []string{"rm -rf /"},
	})
	if err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestApplyRepositoryRequiresFiles(t *testing.T) {
	if err := ApplyRepository(context.Background(), t.TempDir(), false, NodeConfig{}); err == nil {
		t.Fatal("empty config accepted")
	}
}

func TestParseOSRelease(t *testing.T) {
	name, family, version := parseOSRelease(`NAME="Ubuntu"
PRETTY_NAME="Ubuntu 24.04.5 LTS"
ID=ubuntu
ID_LIKE=debian
VERSION_ID="24.04"
`)
	if name != "Ubuntu 24.04.5 LTS" || family != "debian" || version != "24.04" {
		t.Fatalf("ubuntu parse = %q %q %q", name, family, version)
	}
	name, family, version = parseOSRelease("NAME=\"CentOS Stream\"\nID=\"centos\"\nVERSION_ID=\"9\"\n")
	if family != "centos" || version != "9" || name != "CentOS Stream" {
		t.Fatalf("centos parse = %q %q %q", name, family, version)
	}
}

func TestStateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if state, err := loadState(path); err != nil || state != nil {
		t.Fatalf("missing state = %+v err %v", state, err)
	}
	if err := saveState(path, State{AgentID: 5, AgentToken: "mat_x"}); err != nil {
		t.Fatalf("save: %v", err)
	}
	state, err := loadState(path)
	if err != nil || state.AgentID != 5 || state.AgentToken != "mat_x" {
		t.Fatalf("load = %+v err %v", state, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state mode = %v err %v", info, err)
	}
}
