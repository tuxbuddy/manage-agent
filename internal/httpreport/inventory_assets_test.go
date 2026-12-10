package httpreport

import "testing"

// /etc/passwd 存在畸形行（缺字段、空姓名）时不能崩，也不能把畸形行塞进清单。
func TestParsePasswd(t *testing.T) {
	lines := []string{
		"root:x:0:0:root:/root:/bin/bash",
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
		"broken:x:2",
		":x:3:3::/:/bin/sh",
	}
	groups := map[string]string{"0": "root", "1": "daemon"}
	last := map[string]string{"root": "pts/0 10.0.0.1 Mon Dec 10 10:00:00 +0800 2026"}

	users := parsePasswd(lines, groups, last)
	if len(users) != 2 {
		t.Fatalf("users = %d, want 2 (malformed lines skipped): %+v", len(users), users)
	}
	if users[0].Name != "root" || users[0].Group != "root" || users[0].Shell != "/bin/bash" {
		t.Fatalf("unexpected root row: %+v", users[0])
	}
	if users[0].LastLogin == "" {
		t.Fatalf("root last_login missing: %+v", users[0])
	}
	if users[1].Group != "daemon" {
		t.Fatalf("gid->group mapping failed: %+v", users[1])
	}
	// 没有 lastlog 记录的账号留空，界面显示「未知」，不要编造时间。
	if users[1].LastLogin != "" {
		t.Fatalf("daemon last_login = %q, want empty", users[1].LastLogin)
	}
}

// 磁盘资产要剔除容器噪音：宿主机 /proc/1/mounts 里每个 Pod 都有 overlay 与 tmpfs，
// 不过滤会把真实数据盘挤出 100 条上限。
func TestShouldSkipMount(t *testing.T) {
	cases := []struct {
		mount, fs string
		skip      bool
	}{
		{"/", "ext4", false},
		{"/boot", "ext4", false},
		{"/data", "xfs", false},
		{"/", "overlay", true},
		{"/run", "tmpfs", true},
		{"/var/lib/k3s/agent/containerd/x", "ext4", true},
		{"/var/lib/kubelet/pods/abc/volumes/x", "ext4", true},
		{"/boot/efi", "vfat", false},
		{"/sys/firmware/efi/efivars", "efivarfs", true},
		{"/sys/fs/cgroup", "cgroup2", true},
	}
	for _, c := range cases {
		if got := shouldSkipMount(c.mount, c.fs); got != c.skip {
			t.Fatalf("shouldSkipMount(%q, %q) = %v, want %v", c.mount, c.fs, got, c.skip)
		}
	}
}

// dpkg status 里既有已安装包，也有 config-files/deinstall 等残留记录，只应采已安装的；
// Version 带 epoch 与 release 时按容器内 dpkg-query 分支的同一规则拆开。
func TestParseDpkgStatus(t *testing.T) {
	raw := "Package: bash\n" +
		"Status: install ok installed\n" +
		"Version: 5.2.21-2ubuntu4\n" +
		"Architecture: amd64\n" +
		"\n" +
		"Package: curl\n" +
		"Status: install ok installed\n" +
		"Version: 1:8.5.0-2ubuntu10.6\n" +
		"Architecture: amd64\n" +
		"\n" +
		"Package: removed-pkg\n" +
		"Status: deinstall ok config-files\n" +
		"Version: 1.0-1\n" +
		"Architecture: all\n" +
		"\n" +
		"garbage line without colon\n"
	packages := parseDpkgStatus(raw)
	if len(packages) != 2 {
		t.Fatalf("packages = %d, want 2 (config-files must be skipped): %+v", len(packages), packages)
	}
	if packages[0].Name != "bash" || packages[0].Version != "5.2.21" || packages[0].Release != "2ubuntu4" {
		t.Fatalf("bash row = %+v", packages[0])
	}
	// epoch 前缀要去掉，否则版本列显示成 1:8.5.0。
	if packages[1].Name != "curl" || packages[1].Version != "8.5.0" || packages[1].Release != "2ubuntu10.6" {
		t.Fatalf("curl row = %+v", packages[1])
	}
	if packages[0].Source != "deb" {
		t.Fatalf("source = %q, want deb", packages[0].Source)
	}
}
