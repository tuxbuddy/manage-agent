package osinfo

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// realOSRelease 汇总各目标发行版的真实 os-release（取自对应发行版容器的 /etc/os-release 原文）。
var realOSRelease = map[string]string{
	"ubuntu-24.04": `PRETTY_NAME="Ubuntu 24.04.5 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.5 LTS (Noble Numbat)"
VERSION_CODENAME=noble
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
UBUNTU_CODENAME=noble
LOGO=ubuntu-logo`,

	"ubuntu-26.04": `PRETTY_NAME="Ubuntu 26.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="26.04"
VERSION="26.04.1 LTS (Resolute Raccoon)"
VERSION_CODENAME=resolute
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
SUPPORT_URL="https://help.ubuntu.com/"
BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"
PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"
UBUNTU_CODENAME=resolute
LOGO=ubuntu-logo`,

	"debian-12": `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
VERSION="12 (bookworm)"
VERSION_CODENAME=bookworm
ID=debian
HOME_URL="https://www.debian.org/"
SUPPORT_URL="https://www.debian.org/support"
BUG_REPORT_URL="https://bugs.debian.org/"`,

	"debian-13": `PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
VERSION="13 (trixie)"
VERSION_CODENAME=trixie
DEBIAN_VERSION_FULL=13.8
ID=debian
HOME_URL="https://www.debian.org/"
SUPPORT_URL="https://www.debian.org/support"
BUG_REPORT_URL="https://bugs.debian.org/"`,

	"centos-7": `NAME="CentOS Linux"
VERSION="7 (AltArch)"
ID="centos"
ID_LIKE="rhel fedora"
VERSION_ID="7"
PRETTY_NAME="CentOS Linux 7 (AltArch)"
ANSI_COLOR="0;31"
CPE_NAME="cpe:/o:centos:centos:7:server"
HOME_URL="https://www.centos.org/"
BUG_REPORT_URL="https://bugs.centos.org/"

CENTOS_MANTISBT_PROJECT="CentOS-7"
CENTOS_MANTISBT_PROJECT_VERSION="7"
REDHAT_SUPPORT_PRODUCT="centos"
REDHAT_SUPPORT_PRODUCT_VERSION="7"`,

	"centos-stream-9": `NAME="CentOS Stream"
VERSION="9"
ID="centos"
ID_LIKE="rhel fedora"
VERSION_ID="9"
PLATFORM_ID="platform:el9"
PRETTY_NAME="CentOS Stream 9"
ANSI_COLOR="0;31"
LOGO="fedora-logo-icon"
CPE_NAME="cpe:/o:centos:centos:9"
HOME_URL="https://centos.org/"
BUG_REPORT_URL="https://issues.redhat.com/"
REDHAT_SUPPORT_PRODUCT="Red Hat Enterprise Linux 9"
REDHAT_SUPPORT_PRODUCT_VERSION="CentOS Stream"`,

	"centos-stream-10": `NAME="CentOS Stream"
VERSION="10 (Coughlan)"
RELEASE_TYPE=stable
ID="centos"
ID_LIKE="rhel fedora"
VERSION_ID="10"
PLATFORM_ID="platform:el10"
PRETTY_NAME="CentOS Stream 10 (Coughlan)"
ANSI_COLOR="0;31"
LOGO="fedora-logo-icon"
CPE_NAME="cpe:/o:centos:centos:10"
HOME_URL="https://centos.org/"
VENDOR_NAME="CentOS"
VENDOR_URL="https://centos.org/"
BUG_REPORT_URL="https://issues.redhat.com/"
REDHAT_SUPPORT_PRODUCT="Red Hat Enterprise Linux 10"
REDHAT_SUPPORT_PRODUCT_VERSION="CentOS Stream"`,

	"opencloudos-9": `NAME="OpenCloudOS"
VERSION="9.6"
ID="opencloudos"
ID_LIKE="opencloudos"
VERSION_ID="9.6"
PLATFORM_ID="platform:oc9"
PRETTY_NAME="OpenCloudOS 9.6"
ANSI_COLOR="0;31"
CPE_NAME="cpe:/o:opencloudos:opencloudos:9"
HOME_URL="https://www.opencloudos.org/"
BUG_REPORT_URL="https://bugs.opencloudos.tech/"`,
}

func TestParse_RealDistributions(t *testing.T) {
	cases := []struct {
		source   string
		id       string
		like     []string
		version  string
		codename string
		pretty   string
		family   Family
	}{
		{"ubuntu-24.04", "ubuntu", []string{"debian"}, "24.04", "noble", "Ubuntu 24.04.5 LTS", FamilyDebian},
		{"ubuntu-26.04", "ubuntu", []string{"debian"}, "26.04", "resolute", "Ubuntu 26.04.1 LTS", FamilyDebian},
		{"debian-12", "debian", nil, "12", "bookworm", "Debian GNU/Linux 12 (bookworm)", FamilyDebian},
		{"debian-13", "debian", nil, "13", "trixie", "Debian GNU/Linux 13 (trixie)", FamilyDebian},
		{"centos-7", "centos", []string{"rhel", "fedora"}, "7", "", "CentOS Linux 7 (AltArch)", FamilyRHEL},
		{"centos-stream-9", "centos", []string{"rhel", "fedora"}, "9", "", "CentOS Stream 9", FamilyRHEL},
		{"centos-stream-10", "centos", []string{"rhel", "fedora"}, "10", "", "CentOS Stream 10 (Coughlan)", FamilyRHEL},
		// 既有支持范围不回归：OpenCloudOS 仍判为 RHEL 家族
		{"opencloudos-9", "opencloudos", []string{"opencloudos"}, "9.6", "", "OpenCloudOS 9.6", FamilyRHEL},
	}
	for _, c := range cases {
		t.Run(c.source, func(t *testing.T) {
			raw, ok := realOSRelease[c.source]
			if !ok {
				t.Fatalf("missing os-release sample %q", c.source)
			}
			info, err := Parse(raw)
			if err != nil {
				t.Fatalf("Parse returned error: %v", err)
			}
			if info.ID != c.id || info.VersionID != c.version || info.VersionCodename != c.codename ||
				info.PrettyName != c.pretty || info.Family != c.family {
				t.Errorf("unexpected info: %+v", info)
			}
			// nil 与空切片视为等价：ID_LIKE 缺失时两者都可能出现
			if !slices.Equal(info.IDLike, c.like) {
				t.Errorf("IDLike = %v, want %v", info.IDLike, c.like)
			}
			if info.PackageMgr != PackageMgrUnknown {
				t.Errorf("Parse must not guess package manager, got %q", info.PackageMgr)
			}
		})
	}
}

func TestParse_FamilyByIDLike(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		family Family
	}{
		// ID 不在词表内时回退到 ID_LIKE
		{"debian derivative", "ID=linuxmint\nID_LIKE=ubuntu debian\n", FamilyDebian},
		{"rhel derivative", "ID=rocky\nID_LIKE=\"rhel centos fedora\"\n", FamilyRHEL},
		{"suse", "ID=opensuse-leap\nID_LIKE=\"suse opensuse\"\n", FamilySUSE},
		// ID 在词表内时以 ID 为准
		{"id wins over id_like", "ID=tencentos\nID_LIKE=debian\n", FamilyRHEL},
		{"fedora", "ID=fedora\n", FamilyRHEL},
		{"alpine", "ID=alpine\n", FamilyAlpine},
		{"unknown", "ID=plan9\nID_LIKE=\n", FamilyUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			info, err := Parse(c.raw)
			if err != nil {
				t.Fatalf("Parse returned error: %v", err)
			}
			if info.Family != c.family {
				t.Errorf("Family = %q, want %q", info.Family, c.family)
			}
		})
	}
}

func TestParse_Syntax(t *testing.T) {
	info, err := Parse("# comment\n\nNAME='Single Quoted'\nPRETTY_NAME=\"Escaped \\\"quote\\\" and \\\\ backslash\"\nVERSION_ID=7\n")
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if info.PrettyName != `Escaped "quote" and \ backslash` {
		t.Errorf("double-quoted value not unescaped: %q", info.PrettyName)
	}
	if got := unquote("'Single Quoted'"); got != "Single Quoted" {
		t.Errorf("single-quoted value = %q", got)
	}
	if info.VersionID != "7" {
		t.Errorf("unquoted value = %q, want 7", info.VersionID)
	}
}

func TestParse_Missing(t *testing.T) {
	for name, raw := range map[string]string{"empty": "", "comments only": "# nothing here\n", "no key": "garbage\n"} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(raw); !errors.Is(err, ErrNoOSRelease) {
				t.Errorf("Parse(%q) error = %v, want ErrNoOSRelease", raw, err)
			}
		})
	}
	info, _ := Parse("")
	if info.Family != FamilyUnknown || info.PackageMgr != PackageMgrUnknown || info.ID != "" {
		t.Errorf("missing os-release must yield unknown info, got %+v", info)
	}
}

func TestResolvePackageMgr(t *testing.T) {
	// 每个用例给出系统中存在的命令集合，验证"以实际存在的命令为准"
	cases := []struct {
		name   string
		family Family
		has    []string
		want   PackageMgr
	}{
		{"debian with apt", FamilyDebian, []string{"apt-get"}, PackageMgrAPT},
		{"debian without apt", FamilyDebian, []string{"rpm", "yum"}, PackageMgrUnknown},
		{"rhel with dnf", FamilyRHEL, []string{"dnf", "yum"}, PackageMgrDNF},
		{"rhel with yum only", FamilyRHEL, []string{"yum"}, PackageMgrYUM},
		{"rhel prefers dnf over apt", FamilyRHEL, []string{"apt-get", "dnf"}, PackageMgrDNF},
		{"suse with zypper", FamilySUSE, []string{"zypper", "yum"}, PackageMgrZypper},
		{"suse falls back to yum", FamilySUSE, []string{"yum"}, PackageMgrYUM},
		{"alpine", FamilyAlpine, []string{"apk"}, PackageMgrAPK},
		{"unknown infers apt", FamilyUnknown, []string{"apt-get"}, PackageMgrAPT},
		{"unknown infers dnf", FamilyUnknown, []string{"dnf"}, PackageMgrDNF},
		{"unknown prefers apt over apk", FamilyUnknown, []string{"apk", "apt-get"}, PackageMgrAPT},
		{"nothing available", FamilyRHEL, nil, PackageMgrUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			present := make(map[string]bool, len(c.has))
			for _, cmd := range c.has {
				present[cmd] = true
			}
			got := ResolvePackageMgr(c.family, func(cmd string) bool { return present[cmd] })
			if got != c.want {
				t.Errorf("ResolvePackageMgr(%q, %v) = %q, want %q", c.family, c.has, got, c.want)
			}
		})
	}
}

func TestBuildInfo_PrettyNameFallsBackToID(t *testing.T) {
	info := buildInfo(map[string]string{"ID": "centos", "VERSION_ID": "9"}, func(string) bool { return false })
	if info.PrettyName != "centos" {
		t.Errorf("PrettyName = %q, want fallback to ID", info.PrettyName)
	}
	if info.PackageMgr != PackageMgrUnknown {
		t.Errorf("PackageMgr = %q, want unknown when no command exists", info.PackageMgr)
	}
}

func TestParse_IDLikeOrderPreserved(t *testing.T) {
	info, err := Parse("ID=x\nID_LIKE=\"rhel fedora\"\n")
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	if got := strings.Join(info.IDLike, ","); got != "rhel,fedora" {
		t.Errorf("IDLike order = %q, want rhel,fedora", got)
	}
}
