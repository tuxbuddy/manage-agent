package main

import (
	"errors"
	"testing"

	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/osinfo"
)

func present(commands ...string) func(string) bool {
	set := make(map[string]bool, len(commands))
	for _, cmd := range commands {
		set[cmd] = true
	}
	return func(cmd string) bool { return set[cmd] }
}

func TestSelectPackageQuery(t *testing.T) {
	cases := []struct {
		name   string
		family osinfo.Family
		has    func(string) bool
		want   packageQuery
	}{
		// Debian 系以 dpkg 库为准，即使机器上另装了 rpm 命令
		{"debian", osinfo.FamilyDebian, present("dpkg-query"), queryDPKG},
		{"debian with rpm installed too", osinfo.FamilyDebian, present("dpkg-query", "rpm"), queryDPKG},
		{"debian without dpkg-query", osinfo.FamilyDebian, present("rpm"), queryNone},
		// RHEL / SUSE 系都用 rpm
		{"rhel", osinfo.FamilyRHEL, present("rpm"), queryRPM},
		{"suse", osinfo.FamilySUSE, present("rpm", "dpkg-query"), queryRPM},
		{"rhel without rpm", osinfo.FamilyRHEL, present("dpkg-query"), queryNone},
		// 家族无法识别时按实际存在的命令回退
		{"unknown prefers dpkg", osinfo.FamilyUnknown, present("dpkg-query", "rpm"), queryDPKG},
		{"unknown falls back to rpm", osinfo.FamilyUnknown, present("rpm"), queryRPM},
		{"unknown with nothing", osinfo.FamilyUnknown, present(), queryNone},
		{"alpine has neither", osinfo.FamilyAlpine, present("apk"), queryNone},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := selectPackageQuery(c.family, c.has); got != c.want {
				t.Errorf("selectPackageQuery(%q) = %q, want %q", c.family, got, c.want)
			}
		})
	}
}

func TestGetPkgs_NoQueryTool(t *testing.T) {
	// 家族无法识别时按实际存在的命令回退，所以把 PATH 清空来保证 dpkg-query / rpm 都不可见，
	// 不依赖运行测试的镜像里装了什么（Debian 系的镜像自带 dpkg-query）
	t.Setenv("PATH", t.TempDir())
	// 既没有 dpkg-query 也没有 rpm 时，必须返回明确错误而不是空成功
	group, err := GetPkgs(osinfo.FamilyAlpine)
	if !errors.Is(err, errNoPackageQuery) {
		t.Fatalf("GetPkgs without package query tool: err = %v, want errNoPackageQuery", err)
	}
	if group == nil || group.Name != "" {
		t.Errorf("GetPkgs on failure should return an empty group, got %+v", group)
	}
}
