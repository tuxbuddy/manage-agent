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
