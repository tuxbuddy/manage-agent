package dpkg

import "testing"

// realDpkgQueryOutput 是 ubuntu:24.04 容器里 dpkg-query -W 的真实输出片段，
// 并补充了基础镜像中不存在、但真实主机上常见的非 "ii" 状态行。
const realDpkgQueryOutput = "ii \tapt\t2.8.4ubuntu0.1\tarm64\n" +
	"ii \tbase-files\t13ubuntu10.5\tarm64\n" +
	"ii \tbash\t5.2.21-2ubuntu4\tarm64\n" +
	"ii \tbsdutils\t1:2.39.3-9ubuntu6.6\tarm64\n" +
	"ii \tcoreutils\t9.4-3ubuntu6.3\tarm64\n" +
	"ii \tdash\t0.5.12-6ubuntu5\tarm64\n" +
	"ii \tlibc6\t2.39-0ubuntu8.1\tarm64\n" +
	"ii \tlogin\t1:4.13+dfsg1-1ubuntu1\tarm64\n" +
	"ii \tpython3-yaml\t6.0.1-2build2\tall\n" +
	"rc \told-package\t1.0-1\tarm64\n" +
	"un \tnever-installed\t\tarm64\n" +
	"iU \thalf-installed\t2.0-1\tarm64\n" +
	"garbage line without tabs\n" +
	"ii \tbroken-row\t1.0\n"

func TestParseDpkgPackages(t *testing.T) {
	got := parseDpkgPackages(realDpkgQueryOutput)

	// 只保留状态为 "ii" 且字段完整的行
	if len(got) != 9 {
		t.Fatalf("len = %d, want 9; metrics: %+v", len(got), got)
	}

	byName := make(map[string]*struct {
		version, release, arch string
	}, len(got))
	for _, m := range got {
		if m.Name != "package" || m.StrValue == nil {
			t.Fatalf("unexpected metric shape: %+v", m)
		}
		byName[*m.StrValue] = &struct {
			version, release, arch string
		}{m.Tags["version"], m.Tags["release"], m.Tags["arch"]}
	}

	cases := []struct {
		name             string
		version, release string
		arch             string
	}{
		// 无修订号：release 为空
		{"apt", "2.8.4ubuntu0.1", "", "arm64"},
		// 最后一个连字符之后是修订号，epoch 留在版本中
		{"bash", "5.2.21", "2ubuntu4", "arm64"},
		{"bsdutils", "1:2.39.3", "9ubuntu6.6", "arm64"},
		// 架构无关的包为 all
		{"python3-yaml", "6.0.1", "2build2", "all"},
	}
	for _, c := range cases {
		m, ok := byName[c.name]
		if !ok {
			t.Errorf("package %q missing from result", c.name)
			continue
		}
		if m.version != c.version || m.release != c.release || m.arch != c.arch {
			t.Errorf("%s = version %q release %q arch %q, want version %q release %q arch %q",
				c.name, m.version, m.release, c.arch, c.version, c.release, c.arch)
		}
	}

	for _, skipped := range []string{"old-package", "never-installed", "half-installed", "broken-row"} {
		if _, ok := byName[skipped]; ok {
			t.Errorf("package %q should be skipped", skipped)
		}
	}
}

func TestParseDpkgPackages_Empty(t *testing.T) {
	if got := parseDpkgPackages(""); got != nil {
		t.Errorf("expected nil for empty output, got %+v", got)
	}
}

func TestSplitDebianVersion(t *testing.T) {
	cases := []struct {
		in               string
		version, release string
	}{
		{"2.8.4ubuntu0.1", "2.8.4ubuntu0.1", ""},
		{"5.2.21-2ubuntu4", "5.2.21", "2ubuntu4"},
		{"1:2.39.3-9ubuntu6.6", "1:2.39.3", "9ubuntu6.6"},
		// upstream 自身含连字符时，以最后一个连字符为准
		{"3.0.0~pre-1", "3.0.0~pre", "1"},
		{"1.0-2-3", "1.0-2", "3"},
		// 首字符即连字符不是合法版本号，整体视为版本
		{"-1", "-1", ""},
		{"", "", ""},
	}
	for _, c := range cases {
		version, release := splitDebianVersion(c.in)
		if version != c.version || release != c.release {
			t.Errorf("splitDebianVersion(%q) = (%q, %q), want (%q, %q)", c.in, version, release, c.version, c.release)
		}
	}
}
