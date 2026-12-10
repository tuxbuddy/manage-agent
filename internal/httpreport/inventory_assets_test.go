package httpreport

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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

// lastlog 是定长记录 + 按 UID 索引的稀疏二进制库。这里构造 3 条记录验证：
// UID 0 有真实登录（时间 + 终端 + 来源），UID 1 全零（从未登录），UID 2 不在文件里。
func TestParseLastlog(t *testing.T) {
	const recordSize = 296
	data := make([]byte, recordSize*2)

	// UID 0：记录里的时间取 43 上真实的值 0x6b1a1600 = 1796871680 = 2026-12-10 03:01:20 UTC
	//（格式化到宿主 Asia/Shanghai 应为 11:01），终端 pts/0，来源 10.60.64.11
	stamp := time.Date(2026, 12, 10, 3, 1, 20, 0, time.UTC)
	record := data[:recordSize]
	binary.LittleEndian.PutUint64(record[:8], uint64(stamp.Unix()))
	copy(record[8:40], []byte("pts/0"))
	copy(record[40:], []byte("10.60.64.11"))
	// UID 1 保持全零 → 从未登录

	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatalf("load tz: %v", err)
	}
	parsed := parseLastlogAt(data, recordSize, shanghai, "")
	// 03:01 UTC = 11:01 北京时间，格式化必须按宿主时区而不是容器 UTC。
	if got := parsed["0"]; got != "pts/0 10.60.64.11 2026-12-10 11:01" {
		t.Fatalf("uid 0 last login = %q, want 北京时间 11:01", got)
	}
	if parsed["1"] != "从未登录" {
		t.Fatalf("uid 1 (all zero) = %q, want 从未登录", parsed["1"])
	}
	if _, ok := parsed["2"]; ok {
		t.Fatal("uid 2 must not exist (not present in file)")
	}

	// 32 位记录（time_t 4 字节）：必须按 292 字节正确切分，不把时间读错位。
	data32 := make([]byte, 292)
	binary.LittleEndian.PutUint32(data32[:4], uint32(stamp.Unix()))
	copy(data32[4:36], []byte("tty1"))
	copy(data32[36:], []byte("host-a"))
	parsed32 := parseLastlogAt(data32, 292, time.UTC, " UTC")
	if got := parsed32["0"]; !strings.Contains(got, "tty1") || !strings.Contains(got, "host-a") {
		t.Fatalf("32-bit record parse = %q", got)
	}
}

// 宿主时区必须生效：否则「最近登录」会以容器 UTC 显示，和页面上其它时间差 8 小时。
// 这里把 OCM_HOST_ROOT 指到临时目录，写入 etc/timezone 模拟一台 Debian 系宿主机。
func TestHostLocationFromHostTimezone(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "etc", "timezone"), []byte("Asia/Shanghai\n"), 0o644); err != nil {
		t.Fatalf("write timezone: %v", err)
	}
	t.Setenv("OCM_HOST_ROOT", dir)

	loc, suffix := hostLocation()
	if suffix != "" {
		t.Fatalf("suffix = %q, want empty (Asia/Shanghai should resolve via embedded tzdata)", suffix)
	}
	if loc.String() != "Asia/Shanghai" {
		t.Fatalf("location = %q, want Asia/Shanghai", loc)
	}
	// UTC 03:01 在宿主时区应是 11:01。
	if got := time.Unix(1796871680, 0).In(loc).Format("15:04"); got != "11:01" {
		t.Fatalf("formatted = %s, want 11:01", got)
	}
}
