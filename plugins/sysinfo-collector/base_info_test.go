package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestApplyRepoParam(t *testing.T) {
	// 当前实现使用 strings.Replace(src, old, new, 0)，n=0 表示不做替换；
	// 测试旨在锁定该行为，防止后续重构无意改变语义。
	cases := []struct {
		name      string
		in        string
		versionId string
		arch      string
		want      string
	}{
		{"empty", "", "9", "x86_64", ""},
		{"no placeholder", "https://example.com/repo", "9", "x86_64", "https://example.com/repo"},
		{"with placeholders kept (n=0)", "https://x.com/$releasever/$basearch/", "9", "x86_64", "https://x.com/$releasever/$basearch/"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := applyRepoParam(c.in, c.versionId, c.arch); got != c.want {
				t.Errorf("applyRepoParam(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestReadFileWithDefaultRet(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f.txt")

	// 文件不存在时
	ok, content, err := readFileWithDefaultRet(path, "default")
	if ok {
		t.Errorf("ok should be false when file missing")
	}
	if err == nil {
		t.Errorf("err should not be nil when file missing")
	}
	if content != "default" {
		t.Errorf("content = %q, want default", content)
	}

	// 文件存在时
	if err := os.WriteFile(path, []byte("  hello\n  "), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	ok, content, err = readFileWithDefaultRet(path, "default")
	if !ok {
		t.Errorf("ok should be true when file exists")
	}
	if err != nil {
		t.Errorf("err should be nil, got %v", err)
	}
	if content != "hello" {
		t.Errorf("content = %q, want %q (TrimSpace)", content, "hello")
	}
}

func TestGetYumRepo_PathNotExist(t *testing.T) {
	got := getYumRepo(filepath.Join(t.TempDir(), "no-such-dir"), "9", "x86_64")
	if len(got) != 0 {
		t.Errorf("expected empty result for missing path, got %d", len(got))
	}
}

func TestGetYumRepo_ParseRepoFile(t *testing.T) {
	dir := t.TempDir()

	// 1) 写入两个 repo 文件，其中一个仅 1 个 section，另一个 2 个 section
	repoA := `[base]
name=Base
baseurl=https://mirror.example.com/$releasever/$basearch/os
gpgcheck=1
enabled=1
gpgkey=https://mirror.example.com/key
`
	repoB := `[updates]
name=Updates
baseurl=https://mirror.example.com/updates
gpgcheck=0
enabled=1
gpgkey=

[extras]
name=Extras
baseurl=https://mirror.example.com/extras
gpgcheck=0
enabled=0
gpgkey=
`
	// 2) 还有一个非 .repo 后缀的干扰文件
	if err := os.WriteFile(filepath.Join(dir, "a.repo"), []byte(repoA), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.repo"), []byte(repoB), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignore.txt"), []byte("ignored"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	metrics := getYumRepo(dir, "9", "x86_64")
	// ini 库会自带一个 DEFAULT section（即使为空），其也会被遍历输出，
	// 所以这里只断言至少包含我们写入的 3 个 section（base/updates/extras）。
	sectionTags := map[string]bool{}
	for _, m := range metrics {
		if m.Name != "repo" {
			t.Errorf("metric Name = %q, want repo", m.Name)
		}
		sectionTags[m.Tags["sector"]] = true
	}
	for _, want := range []string{"base", "updates", "extras"} {
		if !sectionTags[want] {
			t.Errorf("missing section %q in result: %+v", want, sectionTags)
		}
	}
}

func TestGetYumRepo_SingleFile(t *testing.T) {
	dir := t.TempDir()
	repo := `[only]
name=Only
baseurl=https://example.com/repo
gpgcheck=1
enabled=1
gpgkey=
`
	path := filepath.Join(dir, "only.repo")
	if err := os.WriteFile(path, []byte(repo), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	// 直接传入文件路径而非目录，应当走单文件解析分支
	metrics := getYumRepo(path, "9", "x86_64")
	found := false
	for _, m := range metrics {
		if m.Tags["sector"] == "only" {
			found = true
			if m.Tags["name"] != "Only" {
				t.Errorf("name tag = %q, want Only", m.Tags["name"])
			}
		}
	}
	if !found {
		t.Errorf("expected to find section 'only', got metrics: %+v", metrics)
	}
}
