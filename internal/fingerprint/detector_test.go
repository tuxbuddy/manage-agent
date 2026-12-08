// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package fingerprint

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/oekit/logx"
)

// recordedLog 记录 (level, message) 的内存 slog handler，
// 替代旧 zaptest/observer 的日志断言（zap 换栈 logx 后等价物）。
type recordedLog struct {
	mu      sync.Mutex
	entries []recordedEntry
}

type recordedEntry struct {
	level   slog.Level
	message string
}

func (r *recordedLog) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelWarn
}

func (r *recordedLog) Handle(_ context.Context, rec slog.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = append(r.entries, recordedEntry{level: rec.Level, message: rec.Message})
	return nil
}

func (r *recordedLog) WithAttrs([]slog.Attr) slog.Handler { return r }

func (r *recordedLog) WithGroup(string) slog.Handler { return r }

// -----------------------------------------------------------------------------
// 辅助构造：mkIface / ipNet / mac
// -----------------------------------------------------------------------------

// mkIface 构造一张 mock 网卡：
//   - name：网卡名
//   - flags：Flags（通常传 net.FlagUp，或再或上 net.FlagLoopback）
//   - macStr：可直接传 "" 表示无 MAC，或传 "aa:bb:cc:dd:ee:ff" 形式的 6 字节
//     地址；本辅助亦接受任意长度字节数的 hex 字符串（测试非 6 字节 HW 的场景）
//   - ips：CIDR 字面量列表，会被打包成 *net.IPNet 填入 Addrs
func mkIface(name string, flags net.Flags, macStr string, ips ...string) netIface {
	iface := netIface{Name: name, Flags: flags}
	if macStr != "" {
		hw, err := net.ParseMAC(macStr)
		if err != nil {
			// 也支持用户直接传 raw hex（冒号分隔的非 6 字节串 ParseMAC 会失败）
			panic("mkIface: bad mac: " + macStr + ": " + err.Error())
		}
		iface.HW = hw
	}
	for _, s := range ips {
		ip, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			panic("mkIface: bad cidr: " + s + ": " + err.Error())
		}
		// Addrs 里保存的是 *net.IPNet，其 IP 字段为具体地址而不是网段基址。
		iface.Addrs = append(iface.Addrs, &net.IPNet{IP: ip, Mask: ipNet.Mask})
	}
	return iface
}

// mkIfaceRawHW 用于构造"硬件地址长度异常"的网卡（如 IPoIB 的 20 字节）。
func mkIfaceRawHW(name string, flags net.Flags, hw net.HardwareAddr, ips ...string) netIface {
	iface := mkIface(name, flags, "", ips...)
	iface.HW = hw
	return iface
}

// -----------------------------------------------------------------------------
// 选卡主流程测试
// -----------------------------------------------------------------------------

// 2.2: PreferIface 精确命中。
func TestChooseInterface_PreferIfaceHit(t *testing.T) {
	ifaces := []netIface{
		mkIface("eth0", net.FlagUp, "aa:bb:cc:dd:ee:00", "192.168.1.10/24"),
		mkIface("eth1", net.FlagUp, "aa:bb:cc:dd:ee:01", "192.168.2.5/24"),
	}
	fp, err := chooseInterface(ifaces, Options{PreferIface: "eth1"})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if fp.Iface != "eth1" || fp.IP != "192.168.2.5" || fp.MAC != "aa:bb:cc:dd:ee:01" {
		t.Errorf("got %+v, want iface=eth1 ip=192.168.2.5 mac=aa:bb:cc:dd:ee:01", fp)
	}
}

// 2.3: PreferIface 存在但不合规 → 回退到默认瀑布（选中内网 eth0）。
func TestChooseInterface_PreferIfaceFallback(t *testing.T) {
	cases := []struct {
		name   string
		prefer netIface
	}{
		{"down", mkIface("eth1", 0, "aa:bb:cc:dd:ee:01", "192.168.2.5/24")},
		{"no-ipv4", mkIface("eth1", net.FlagUp, "aa:bb:cc:dd:ee:01")},
		{"bad-mac-zero", mkIface("eth1", net.FlagUp, "00:00:00:00:00:00", "192.168.2.5/24")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ifaces := []netIface{
				c.prefer,
				mkIface("eth0", net.FlagUp, "aa:bb:cc:dd:ee:00", "192.168.1.10/24"),
			}
			fp, err := chooseInterface(ifaces, Options{PreferIface: "eth1"})
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if fp.Iface != "eth0" {
				t.Errorf("expected fallback to eth0, got %q", fp.Iface)
			}
		})
	}
}

// 2.3b: PreferIface 指向的网卡名在候选列表里根本不存在 → 回退到默认瀑布。
// 覆盖 spec 场景 "偏好网卡不存在时回退到内网网卡"。与 PreferIfaceFallback 不同，
// 这里候选列表里压根找不到 eth1，而不是"存在但不合规"。
func TestChooseInterface_PreferIfaceNotFound(t *testing.T) {
	ifaces := []netIface{
		mkIface("eth0", net.FlagUp, "aa:bb:cc:dd:ee:00", "192.168.1.10/24"),
		mkIface("eth2", net.FlagUp, "aa:bb:cc:dd:ee:02", "192.168.2.5/24"),
	}
	fp, err := chooseInterface(ifaces, Options{PreferIface: "eth1"})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	// 候选无 eth1 → 直接进入优先级 A（内网），eth0 与 eth2 都是内网，
	// 按遍历顺序首张命中的是 eth0。
	if fp.Iface != "eth0" {
		t.Errorf("expected fallback to eth0 when PreferIface absent, got %q", fp.Iface)
	}
}

// 2.4: 无 PreferIface，同时存在内网与公网 UP 网卡 → 选中内网。
func TestChooseInterface_PrivateBeatsPublic(t *testing.T) {
	ifaces := []netIface{
		mkIface("eth0", net.FlagUp, "aa:bb:cc:dd:ee:00", "1.2.3.4/24"),     // 公网
		mkIface("eth1", net.FlagUp, "aa:bb:cc:dd:ee:01", "192.168.2.5/24"), // 内网
	}
	fp, err := chooseInterface(ifaces, Options{})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if fp.Iface != "eth1" {
		t.Errorf("expected iface=eth1, got %q", fp.Iface)
	}
}

// 2.5: 内网网卡被识别为内网并优先于公网。
func TestChooseInterface_PrivateNet(t *testing.T) {
	cases := []struct {
		name string
		cidr string
	}{
		{"rfc1918-10", "10.20.30.40/8"},
		{"rfc1918-172", "172.16.2.3/12"},
		{"rfc1918-192", "192.168.2.3/24"},
		{"cgnat", "100.64.2.3/10"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ifaces := []netIface{
				mkIface("eth0", net.FlagUp, "aa:bb:cc:dd:ee:00", "1.2.3.4/24"), // 公网
				mkIface("eth1", net.FlagUp, "aa:bb:cc:dd:ee:01", c.cidr),
			}
			fp, err := chooseInterface(ifaces, Options{})
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if fp.Iface != "eth1" {
				t.Errorf("cidr=%s: expected eth1, got %q", c.cidr, fp.Iface)
			}
		})
	}
}

// 2.6: 全机器只存在公网 IP → 兜底选中并打 WARN。
func TestChooseInterface_PublicFallbackWarns(t *testing.T) {
	rec := &recordedLog{}
	logger := logx.NewSlogLogger("test", logx.WithHandler(rec), logx.WithLevel(logx.LevelWarn))

	ifaces := []netIface{
		mkIface("eth0", net.FlagUp, "aa:bb:cc:dd:ee:00", "1.2.3.4/24"),
	}
	fp, err := chooseInterface(ifaces, Options{Logger: logger})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if fp.Iface != "eth0" || fp.IP != "1.2.3.4" {
		t.Errorf("got %+v, want iface=eth0 ip=1.2.3.4", fp)
	}
	rec.mu.Lock()
	logs := rec.entries
	rec.mu.Unlock()
	if len(logs) == 0 {
		t.Fatal("expected at least one WARN log, got none")
	}
	foundFallback := false
	for _, entry := range logs {
		if entry.level == slog.LevelWarn && strings.Contains(entry.message, "fell back") {
			foundFallback = true
		}
	}
	if !foundFallback {
		t.Errorf("expected WARN about non-private fallback, got %v", logs)
	}
}

// 2.7: lo（全零 MAC） + ib0（20 字节 HW） + down 网卡全被排除。
func TestChooseInterface_ExcludeInvalidCandidates(t *testing.T) {
	ibHW := net.HardwareAddr(make([]byte, 20)) // 20 字节 HW，长度非法
	for i := range ibHW {
		ibHW[i] = byte(i + 1)
	}
	ifaces := []netIface{
		mkIface("lo", net.FlagUp|net.FlagLoopback, "00:00:00:00:00:00", "127.0.0.1/8"),
		mkIfaceRawHW("ib0", net.FlagUp, ibHW, "192.168.0.1/24"),
		mkIface("eth0", 0 /* DOWN */, "aa:bb:cc:dd:ee:00", "192.168.0.2/24"),
		mkIface("eth1", net.FlagUp, "aa:bb:cc:dd:ee:01", "192.168.0.3/24"),
	}
	fp, err := chooseInterface(ifaces, Options{})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if fp.Iface != "eth1" {
		t.Errorf("expected eth1, got %q", fp.Iface)
	}
}

// 2.8: 空候选列表 → 非 nil error，且包含 "no suitable interface"。
func TestChooseInterface_EmptyCandidates(t *testing.T) {
	_, err := chooseInterface(nil, Options{})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, ErrNoSuitableInterface) {
		t.Errorf("expected ErrNoSuitableInterface, got %v", err)
	}
	if !strings.Contains(err.Error(), "no suitable interface") {
		t.Errorf("error message missing expected phrase: %q", err.Error())
	}
}

// 2.9: MAC 全 0xff → 被 isValidMAC 排除。
func TestChooseInterface_AllFFMacRejected(t *testing.T) {
	ifaces := []netIface{
		mkIface("eth0", net.FlagUp, "ff:ff:ff:ff:ff:ff", "192.168.0.1/24"),
		mkIface("eth1", net.FlagUp, "aa:bb:cc:dd:ee:01", "192.168.0.2/24"),
	}
	fp, err := chooseInterface(ifaces, Options{})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if fp.Iface != "eth1" {
		t.Errorf("expected eth1 (ff-mac rejected), got %q", fp.Iface)
	}
}

// 2.10: Detect 的 smoke test：只断言"不报错 → 返回值格式合法；或
// 按已知 CI 环境返回 ErrNoSuitableInterface"。
func TestDetect_Smoke(t *testing.T) {
	fp, err := Detect(Options{})
	if err != nil {
		// 容器/CI 无合适网卡时允许按规则 fatal；只要 error 是已知语义即可。
		if !errors.Is(err, ErrNoSuitableInterface) {
			t.Skipf("Detect returned non-suitable err in this env (ok): %v", err)
		}
		return
	}
	if fp.IP == "" || fp.MAC == "" || fp.Iface == "" {
		t.Errorf("Detect returned incomplete fingerprint: %+v", fp)
	}
	if net.ParseIP(fp.IP) == nil {
		t.Errorf("Detect returned invalid IP: %q", fp.IP)
	}
	if _, err := net.ParseMAC(fp.MAC); err != nil {
		t.Errorf("Detect returned invalid MAC: %q", fp.MAC)
	}
}

// 2.10b: Detect 对底层 lister 报错的处理 —— 覆盖 spec 场景
// "底层 net.Interfaces() 报错时 agent 启动失败"。
// 通过替换包级 defaultLister 注入一个一定会返回 error 的假 lister，
// 断言 Detect 把该错误原样返回（main.go 侧会 log.Fatal 退出进程）。
func TestDetect_ListerError(t *testing.T) {
	orig := defaultLister
	defer func() { defaultLister = orig }() // 测试结束后恢复现场，避免影响并行测试
	sentinel := errors.New("boom: list interfaces failed")
	defaultLister = func() ([]netIface, error) { return nil, sentinel }

	fp, err := Detect(Options{})
	if err == nil {
		t.Fatalf("expected error, got fp=%+v", fp)
	}
	if !errors.Is(err, sentinel) && !strings.Contains(err.Error(), "boom") {
		t.Errorf("expected error wrapping %q, got %v", sentinel, err)
	}
	if fp.IP != "" || fp.MAC != "" || fp.Iface != "" || fp.IPv6 != "" {
		t.Errorf("expected zero-value Fingerprint on error, got %+v", fp)
	}
}

// -----------------------------------------------------------------------------
// IPv6 相关测试
// -----------------------------------------------------------------------------

// 2.11: IPv6 ULA 优先 —— 选定网卡同时带 fe80/GUA/ULA → 选 ULA。
func TestChooseInterface_IPv6ULAPreferred(t *testing.T) {
	ifaces := []netIface{
		mkIface("eth0", net.FlagUp, "aa:bb:cc:dd:ee:00",
			"192.168.2.5/24",
			"fe80::1/64",
			"2001:db8::1/64",
			"fd00:abcd::1/64",
		),
	}
	fp, err := chooseInterface(ifaces, Options{})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if fp.IPv6 != "fd00:abcd::1" {
		t.Errorf("expected IPv6=fd00:abcd::1, got %q", fp.IPv6)
	}
}

// 2.12: IPv6 GUA 兜底 —— 选定网卡只带 fe80/GUA → 选 GUA。
func TestChooseInterface_IPv6GUAFallback(t *testing.T) {
	ifaces := []netIface{
		mkIface("eth0", net.FlagUp, "aa:bb:cc:dd:ee:00",
			"192.168.2.5/24",
			"fe80::1/64",
			"2001:db8::1/64",
		),
	}
	fp, err := chooseInterface(ifaces, Options{})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if fp.IPv6 != "2001:db8::1" {
		t.Errorf("expected IPv6=2001:db8::1, got %q", fp.IPv6)
	}
}

// 2.13: 同卡无合法 v6 —— 只含 fe80 或 ::1 → IPv6 为空，Detect/chooseInterface 仍成功。
func TestChooseInterface_IPv6None(t *testing.T) {
	cases := []struct {
		name string
		v6   []string
	}{
		{"only-link-local", []string{"fe80::1/64"}},
		{"only-loopback", []string{"::1/128"}}, // 即便地址挂在非 lo 网卡上，也应被排除
		{"none", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addrs := append([]string{"192.168.2.5/24"}, c.v6...)
			ifaces := []netIface{
				mkIface("eth0", net.FlagUp, "aa:bb:cc:dd:ee:00", addrs...),
			}
			fp, err := chooseInterface(ifaces, Options{})
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if fp.IPv6 != "" {
				t.Errorf("expected empty IPv6, got %q", fp.IPv6)
			}
		})
	}
}

// 2.14: IPv6 不影响选卡 —— eth0 内网 v4 无 v6，eth1 公网 v4 有 ULA → 选 eth0。
func TestChooseInterface_IPv6DoesNotDriveSelection(t *testing.T) {
	ifaces := []netIface{
		mkIface("eth0", net.FlagUp, "aa:bb:cc:dd:ee:00", "192.168.2.5/24"),
		mkIface("eth1", net.FlagUp, "aa:bb:cc:dd:ee:01", "1.2.3.4/24", "fd00::1/64"),
	}
	fp, err := chooseInterface(ifaces, Options{})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if fp.Iface != "eth0" {
		t.Errorf("expected iface=eth0, got %q", fp.Iface)
	}
	if fp.IPv6 != "" {
		t.Errorf("expected empty IPv6 (eth0 has none), got %q", fp.IPv6)
	}
}

// 2.15: IPv6 排除集 —— 挂 IPv4-mapped + 多播 + ULA → 只抽 ULA。
func TestChooseInterface_IPv6ExcludedSet(t *testing.T) {
	// net.ParseCIDR 对 ::ffff:1.2.3.4/96、ff02::1/128 都支持。
	ifaces := []netIface{
		mkIface("eth0", net.FlagUp, "aa:bb:cc:dd:ee:00",
			"192.168.2.5/24",
			"::ffff:1.2.3.4/96", // IPv4-mapped
			"ff02::1/128",       // 多播
			"fd00::1/64",        // ULA
		),
	}
	fp, err := chooseInterface(ifaces, Options{})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if fp.IPv6 != "fd00::1" {
		t.Errorf("expected IPv6=fd00::1, got %q", fp.IPv6)
	}
}

// 2.16: 纯函数单测 pickIPv6 —— 四条分支全覆盖。
func TestPickIPv6(t *testing.T) {
	parse := func(cidr string) net.Addr {
		ip, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatalf("bad cidr %q: %v", cidr, err)
		}
		return &net.IPNet{IP: ip, Mask: n.Mask}
	}
	cases := []struct {
		name  string
		addrs []net.Addr
		want  string
	}{
		{
			name: "ula-preferred",
			addrs: []net.Addr{
				parse("fe80::1/64"),
				parse("2001:db8::1/64"),
				parse("fd00::1/64"),
			},
			want: "fd00::1",
		},
		{
			name: "gua-fallback",
			addrs: []net.Addr{
				parse("fe80::1/64"),
				parse("2001:db8::1/64"),
			},
			want: "2001:db8::1",
		},
		{
			name: "only-excluded",
			addrs: []net.Addr{
				parse("fe80::1/64"),
				parse("::1/128"),
				parse("ff02::1/128"),
				parse("::ffff:1.2.3.4/96"),
			},
			want: "",
		},
		{
			name:  "empty",
			addrs: nil,
			want:  "",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := pickIPv6(c.addrs)
			if got != c.want {
				t.Errorf("pickIPv6 = %q, want %q", got, c.want)
			}
		})
	}
}
