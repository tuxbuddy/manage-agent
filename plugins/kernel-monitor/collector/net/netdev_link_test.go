package net

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
)

// fixtureNetDevDir 生成 /sys/class/net 夹具：
//   - eth0：物理网卡全量（speed/duplex/operstate/carrier/carrier_changes/mtu）
//   - eth1：链路降级（speed=100 duplex=half carrier_changes 累计）
//   - bond0：bond 控制目录（slaves 两成员 + active_slave + mode + mii_status）
//   - veth0：虚拟网卡（speed=-1 哨兵、无 duplex/carrier 文件）→ speed/duplex/carrier 缺席
func fixtureNetDevDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	write := func(path, content string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	write(filepath.Join(dir, "eth0", "speed"), "10000\n")
	write(filepath.Join(dir, "eth0", "duplex"), "full\n")
	write(filepath.Join(dir, "eth0", "operstate"), "up\n")
	write(filepath.Join(dir, "eth0", "carrier"), "1\n")
	write(filepath.Join(dir, "eth0", "carrier_changes"), "2\n")
	write(filepath.Join(dir, "eth0", "mtu"), "1500\n")

	write(filepath.Join(dir, "eth1", "speed"), "100\n")
	write(filepath.Join(dir, "eth1", "duplex"), "half\n")
	write(filepath.Join(dir, "eth1", "operstate"), "up\n")
	write(filepath.Join(dir, "eth1", "carrier"), "1\n")
	write(filepath.Join(dir, "eth1", "carrier_changes"), "17\n")
	write(filepath.Join(dir, "eth1", "mtu"), "1500\n")

	write(filepath.Join(dir, "bond0", "operstate"), "up\n")
	write(filepath.Join(dir, "bond0", "carrier"), "1\n")
	write(filepath.Join(dir, "bond0", "mtu"), "1500\n")
	write(filepath.Join(dir, "bond0", "bonding", "slaves"), "eth0 eth1\n")
	write(filepath.Join(dir, "bond0", "bonding", "active_slave"), "eth0\n")
	write(filepath.Join(dir, "bond0", "bonding", "mode"), "active-backup 1\n")
	write(filepath.Join(dir, "bond0", "bonding", "mii_status"), "up\n")

	// 虚拟网卡：speed=-1（内核哨兵）、无 duplex/carrier/carrier_changes 文件。
	write(filepath.Join(dir, "veth0", "speed"), "-1\n")
	write(filepath.Join(dir, "veth0", "operstate"), "up\n")
	write(filepath.Join(dir, "veth0", "mtu"), "65535\n")
	return dir
}

func newNetDevLinkTaskAt(dir string) *NetDevLinkTask {
	cfg := &config.AppConfig{}
	cfg.Net.NetDevLink.Enabled = true
	cfg.Net.NetDevLink.Interval = 10
	task := NewNetDevLinkTask(cfg)
	task.SysNetDir = dir
	return task
}

func TestNetDevLinkCollect(t *testing.T) {
	task := newNetDevLinkTaskAt(fixtureNetDevDir(t))
	got, err := task.DoCollect(time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("DoCollect: %v", err)
	}
	type key struct {
		name, dev string
	}
	type rec struct {
		num   float64
		str   string
		isNum bool
	}
	byKey := map[key]rec{}
	for _, m := range got {
		dev := m.Tags["device"]
		if _, dup := byKey[key{m.Name, dev}]; dup {
			t.Fatalf("duplicate metric %s device=%s", m.Name, dev)
		}
		r := rec{}
		if m.NumValue != nil {
			r.num, r.isNum = *m.NumValue, true
		}
		if m.StrValue != nil {
			r.str = *m.StrValue
		}
		byKey[key{m.Name, dev}] = r
	}
	expectNum := map[key]float64{
		{"kernel_monitor.netdev.speed_mbps", "eth0"}:            10000,
		{"kernel_monitor.netdev.carrier", "eth0"}:               1,
		{"kernel_monitor.netdev.carrier_changes_total", "eth0"}: 2,
		{"kernel_monitor.netdev.mtu", "eth0"}:                   1500,
		{"kernel_monitor.netdev.speed_mbps", "eth1"}:            100,
		{"kernel_monitor.netdev.carrier_changes_total", "eth1"}: 17,
		{"kernel_monitor.netdev.mtu", "bond0"}:                  1500,
		{"kernel_monitor.bond.slaves_total", "bond0"}:           2,
		{"kernel_monitor.netdev.mtu", "veth0"}:                  65535,
	}
	expectStr := map[key]string{
		{"kernel_monitor.netdev.duplex", "eth0"}:      "full",
		{"kernel_monitor.netdev.operstate", "eth0"}:   "up",
		{"kernel_monitor.netdev.duplex", "eth1"}:      "half",
		{"kernel_monitor.bond.active_slave", "bond0"}: "eth0",
		{"kernel_monitor.bond.mode", "bond0"}:         "active-backup",
		{"kernel_monitor.bond.mii_status", "bond0"}:   "up",
		{"kernel_monitor.netdev.operstate", "veth0"}:  "up",
	}
	for k, want := range expectNum {
		got, ok := byKey[k]
		if !ok || !got.isNum || got.num != want {
			t.Errorf("%v = %+v, want %v", k, got, want)
		}
	}
	for k, want := range expectStr {
		got, ok := byKey[k]
		if !ok || got.isNum || got.str != want {
			t.Errorf("%v = %+v, want %q", k, got, want)
		}
	}
	// 虚拟网卡：speed=-1 与缺文件 → speed/duplex/carrier/carrier_changes 缺席，
	// 不伪造（issue 口径）。
	for _, absent := range []key{
		{"kernel_monitor.netdev.speed_mbps", "veth0"},
		{"kernel_monitor.netdev.duplex", "veth0"},
		{"kernel_monitor.netdev.carrier", "veth0"},
		{"kernel_monitor.netdev.carrier_changes_total", "veth0"},
	} {
		if _, ok := byKey[absent]; ok {
			t.Errorf("%v must be absent for virtual NIC (no fake value)", absent)
		}
	}
	// eth0 无 bonding 控制目录 → 无 bond 指标。
	for _, absent := range []key{
		{"kernel_monitor.bond.slaves_total", "eth0"},
		{"kernel_monitor.bond.mode", "eth0"},
	} {
		if _, ok := byKey[absent]; ok {
			t.Errorf("%v must be absent for non-bond device", absent)
		}
	}
}

func TestNetDevLinkDisabledProducesNothing(t *testing.T) {
	// 默认关：NewAppConfig 未配置 netdev_link 时 Enabled=false（双门里
	// manager 只在 Enabled && Interval>0 才注册任务——关闭零读零序列）。
	path := filepath.Join(t.TempDir(), "app.conf.yml")
	if err := os.WriteFile(path, []byte("app:\n  log_level: debug\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := config.NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if cfg.Net.NetDevLink.Enabled {
		t.Error("netdev_link.enabled must default false")
	}
}

func TestNetDevLinkUnsupportedWhenNoSysfs(t *testing.T) {
	task := newNetDevLinkTaskAt(filepath.Join(t.TempDir(), "absent"))
	if _, err := task.DoCollect(time.Unix(1700000000, 0)); err == nil {
		t.Fatal("want unsupported error for missing /sys/class/net")
	} else if !strings.Contains(err.Error(), "unsupported") {
		t.Errorf("error %q should mention unsupported", err)
	}
}
