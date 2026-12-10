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
