package main

import (
	"os"
	"path/filepath"
	"testing"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
)

// debianSources 是 debian:12 容器里 /etc/apt/sources.list.d/debian.sources 的原文。
const debianSources = `Types: deb
# http://snapshot.debian.org/archive/debian/20261123T000000Z
URIs: http://deb.debian.org/debian
Suites: bookworm bookworm-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
# http://snapshot.debian.org/archive/debian-security/20261123T000000Z
URIs: http://deb.debian.org/debian-security
Suites: bookworm-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
`

// ubuntuSources 取自 ubuntu:24.04 的 /etc/apt/sources.list.d/ubuntu.sources：
// 两个 stanza 为原文， stanza 之前的大段说明注释只保留首尾几行。
const ubuntuSources = `# See http://help.ubuntu.com/community/UpgradeNotes for how to upgrade to
# newer versions of the distribution.

## Ubuntu distribution repository
##   <name>-updates   - Major bug fix updates produced after the final release of the
##                      distribution.
## See the sources.list(5) manual page for further settings.
Types: deb
URIs: http://ports.ubuntu.com/ubuntu-ports/
Suites: noble noble-updates noble-backports
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

## Ubuntu security updates. Aside from URIs and Suites,
## this should mirror your choices in the previous section.
Types: deb
URIs: http://ports.ubuntu.com/ubuntu-ports/
Suites: noble-security
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
`

// dockerList 是 scripts/check-environment.sh 在 Ubuntu 上写入的 Docker 官方源（单行格式）。
const dockerList = "deb [arch=arm64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable\n"

func writeSourceFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

type repoKey struct {
	sector, uri, name, enabled, gpgCheck, gpgKey string
}

func repoKeys(metrics []*pb.Metric) []repoKey {
	keys := make([]repoKey, 0, len(metrics))
	for _, m := range metrics {
		value := ""
		if m.StrValue != nil {
			value = *m.StrValue
		}
		keys = append(keys, repoKey{m.Tags["sector"], value, m.Tags["name"], m.Tags["enabled"],
			m.Tags["gpg_check"], m.Tags["gpg_key"]})
	}
	return keys
}

func TestGetAptSources_Deb822(t *testing.T) {
	cases := []struct {
		name    string
		file    string
		content string
		want    []repoKey
	}{
		{
			// 字段之间夹注释行不能打断 stanza
			"debian 12", "debian.sources", debianSources, []repoKey{
				{"debian", "http://deb.debian.org/debian", "bookworm/main", "1", "1", "/usr/share/keyrings/debian-archive-keyring.gpg"},
				{"debian", "http://deb.debian.org/debian", "bookworm-updates/main", "1", "1", "/usr/share/keyrings/debian-archive-keyring.gpg"},
				{"debian", "http://deb.debian.org/debian-security", "bookworm-security/main", "1", "1", "/usr/share/keyrings/debian-archive-keyring.gpg"},
			},
		},
		{
			// 一个 stanza 展开为 suite × component
			"ubuntu 24.04", "ubuntu.sources", ubuntuSources, []repoKey{
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble/main", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble/universe", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble/restricted", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble/multiverse", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble-updates/main", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble-updates/universe", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble-updates/restricted", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble-updates/multiverse", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble-backports/main", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble-backports/universe", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble-backports/restricted", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble-backports/multiverse", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble-security/main", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble-security/universe", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble-security/restricted", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
				{"ubuntu", "http://ports.ubuntu.com/ubuntu-ports/", "noble-security/multiverse", "1", "1", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"},
			},
		},
		{
			// 多值可拆成多行 / 缩进续行；字段名大小写不敏感；Enabled: no 的 stanza 跳过
			"continuation and disabled stanza", "x.sources", "TYPES: deb\nuris: https://mirror.example.com/repo\nSUITES: stable\n  stable-updates\nComponents: base\n  extra\n\nTypes: deb\nURIs: https://disabled.example.com/repo\nSuites: stable\nComponents: base\nEnabled: no\n", []repoKey{
				{"x", "https://mirror.example.com/repo", "stable/base", "1", "", ""},
				{"x", "https://mirror.example.com/repo", "stable/extra", "1", "", ""},
				{"x", "https://mirror.example.com/repo", "stable-updates/base", "1", "", ""},
				{"x", "https://mirror.example.com/repo", "stable-updates/extra", "1", "", ""},
			},
		},
		{
			// 没有任何 component 的扁平仓库；deb-src 不采集
			"flat repository and deb-src skipped", "x.sources", "Types: deb deb-src\nURIs: https://flat.example.com/repo/\nSuites: ./\n\nTypes: deb-src\nURIs: https://src.example.com/repo\nSuites: noble\nComponents: main\n", []repoKey{
				{"x", "https://flat.example.com/repo/", "./", "1", "", ""},
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := writeSourceFile(t, t.TempDir(), c.file, c.content)
			got := repoKeys(getAptSources(path))
			if len(got) != len(c.want) {
				t.Fatalf("got %d repos, want %d: %+v", len(got), len(c.want), got)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Errorf("repo[%d] = %+v, want %+v", i, got[i], c.want[i])
				}
			}
		})
	}
}

func TestGetAptSources_ListFormat(t *testing.T) {
	content := "# commented out\n" +
		"# deb http://archive.example.com/ubuntu jammy main\n" +
		"deb http://archive.example.com/ubuntu jammy main restricted universe\n" +
		"\tdeb   [arch=amd64 signed-by=/usr/share/keyrings/x.gpg] http://a.example.com/repo  bookworm  main\n" +
		dockerList +
		"deb-src http://archive.example.com/ubuntu jammy main\n" +
		"deb http://flat.example.com/repo/ ./\n" +
		"deb [unclosed option\n" +
		"deb only-uri\n"
	path := writeSourceFile(t, t.TempDir(), "sources.list", content)

	want := []repoKey{
		{"sources", "http://archive.example.com/ubuntu", "jammy/main", "1", "", ""},
		{"sources", "http://archive.example.com/ubuntu", "jammy/restricted", "1", "", ""},
		{"sources", "http://archive.example.com/ubuntu", "jammy/universe", "1", "", ""},
		{"sources", "http://a.example.com/repo", "bookworm/main", "1", "1", "/usr/share/keyrings/x.gpg"},
		{"sources", "https://download.docker.com/linux/ubuntu", "noble/stable", "1", "1", "/etc/apt/keyrings/docker.asc"},
		{"sources", "http://flat.example.com/repo/", "./", "1", "", ""},
	}
	got := repoKeys(getAptSources(path))
	if len(got) != len(want) {
		t.Fatalf("got %d repos, want %d: %+v", len(got), len(want), got)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Errorf("repo[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestGetAptSources_PartsDirectory(t *testing.T) {
	dir := t.TempDir()
	writeSourceFile(t, dir, "zz-extra.sources", "Types: deb\nURIs: https://z.example.com/repo\nSuites: stable\nComponents: main\n")
	writeSourceFile(t, dir, "docker.list", dockerList)
	// apt 不读取的文件：扩展名不符、隐藏文件、备份文件
	writeSourceFile(t, dir, "ignore.txt", dockerList)
	writeSourceFile(t, dir, ".hidden.list", dockerList)
	writeSourceFile(t, dir, "old.list.disabled", dockerList)
	writeSourceFile(t, dir, "backup.list~", dockerList)

	got := repoKeys(getAptSources(dir))
	want := []repoKey{
		{"docker", "https://download.docker.com/linux/ubuntu", "noble/stable", "1", "1", "/etc/apt/keyrings/docker.asc"},
		{"zz-extra", "https://z.example.com/repo", "stable/main", "1", "", ""},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d repos, want %d: %+v", len(got), len(want), got)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Errorf("repo[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestGetAptSources_MissingPaths(t *testing.T) {
	if got := getAptSources(filepath.Join(t.TempDir(), "no-such-file"), filepath.Join(t.TempDir(), "no-such-dir")); len(got) != 0 {
		t.Errorf("expected no metrics for missing paths, got %+v", got)
	}
}

func TestAptPartFileName(t *testing.T) {
	accepted := []string{"a.list", "a.sources", "ubuntu.sources", "10-extra.list"}
	rejected := []string{"a.txt", "a.list.disabled", "a.list~", ".hidden.list", "a.conf"}
	for _, name := range accepted {
		if !aptPartFileName(name) {
			t.Errorf("aptPartFileName(%q) = false, want true", name)
		}
	}
	for _, name := range rejected {
		if aptPartFileName(name) {
			t.Errorf("aptPartFileName(%q) = true, want false", name)
		}
	}
}

func TestAptOption(t *testing.T) {
	options := "arch=amd64 signed-by=/etc/apt/keyrings/docker.asc key=/k"
	if got := aptOption(options, "signed-by"); got != "/etc/apt/keyrings/docker.asc" {
		t.Errorf("aptOption signed-by = %q", got)
	}
	if got := aptOption(options, "SIGNED-BY"); got != "/etc/apt/keyrings/docker.asc" {
		t.Errorf("option name should be case-insensitive, got %q", got)
	}
	if got := aptOption(options, "missing"); got != "" {
		t.Errorf("missing option = %q, want empty", got)
	}
	if got := aptOption("", "signed-by"); got != "" {
		t.Errorf("empty options = %q, want empty", got)
	}
}
