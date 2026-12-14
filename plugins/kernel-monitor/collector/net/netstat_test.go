package net

import (
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
)

// netstatFixture 是真实形态的 /proc/net/netstat 样本：
// 表头行 + 数值行成对；只含 Tcp/TcpExt（外加一段 Ip 验证范围裁剪）。
const netstatFixture = `Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts
Tcp: 1 200 120000 -1 5120 4096 128 64 96 1048576 987654 512 3 1024
TcpExt: SyncookiesReceived ListenOverflows ListenDrops TCPTimeouts TCPLostRetransmit PruneCalled OfoPruned
TcpExt: 0 2 3 45 6 7 8
Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests OutDiscards OutNoRoutes
Ip: 1 64 1000 0 0 0 0 0 900 800 0 0
`

func TestParseNetstat_TcpSections(t *testing.T) {
	sections, err := ParseNetstat(netstatFixture)
	if err != nil {
		t.Fatalf("ParseNetstat: %v", err)
	}
	if _, ok := sections["Ip"]; ok {
		t.Errorf("Ip section must not be collected (#70 D1 白名单范围)")
	}
	tcp := sections["Tcp"]
	if tcp["ActiveOpens"] != 5120 || tcp["RetransSegs"] != 512 || tcp["CurrEstab"] != 96 {
		t.Errorf("Tcp values wrong: %+v", tcp)
	}
	// MaxConn = -1（内核哨兵值）：解析为数值如实保留
	if tcp["MaxConn"] != -1 {
		t.Errorf("MaxConn = %v, want -1", tcp["MaxConn"])
	}
	ext := sections["TcpExt"]
	if ext["ListenOverflows"] != 2 || ext["TCPTimeouts"] != 45 || ext["OfoPruned"] != 8 {
		t.Errorf("TcpExt values wrong: %+v", ext)
	}
}

func TestNetstatTask_DefaultWhitelistAndNames(t *testing.T) {
	cfg := &config.AppConfig{}
	task := NewNetstatTask(cfg)
	sections, err := ParseNetstat(netstatFixture)
	if err != nil {
		t.Fatalf("ParseNetstat: %v", err)
	}
	got := map[string]bool{}
	for _, m := range task.ToMetrics(sections, 1) {
		got[m.Name] = true
	}
	for _, field := range DefaultNetstatFields {
		// ActiveOpens → active_opens 等 snake 后缀由 SnakeCase 单测保证
		if !hasSuffixField(got, "kernel_monitor.netstat.", field) {
			t.Errorf("default field %s missing, got %v", field, got)
		}
	}
	// 白名单外（RtoAlgorithm/MaxConn 等）不产出
	if hasSuffixField(got, "kernel_monitor.netstat.", "RtoAlgorithm") {
		t.Errorf("RtoAlgorithm must be dropped by default whitelist")
	}
	if hasSuffixField(got, "kernel_monitor.netstat.", "MaxConn") {
		t.Errorf("MaxConn must be dropped by default whitelist")
	}
	// 名字形态抽查
	if !got["kernel_monitor.netstat.tcp.active_opens"] {
		t.Errorf("missing kernel_monitor.netstat.tcp.active_opens")
	}
	if !got["kernel_monitor.netstat.tcp_ext.listen_overflows"] {
		t.Errorf("missing kernel_monitor.netstat.tcp_ext.listen_overflows")
	}
	if len(got) != len(DefaultNetstatFields) {
		t.Errorf("emitted %d, want %d", len(got), len(DefaultNetstatFields))
	}
}

// hasSuffixField 判断集合中是否存在以 prefix 开头且含 raw 字段名的指标
//（netstat 名字是 snake 后缀，这里用 SnakeCase(raw) 精确匹配）。
func hasSuffixField(got map[string]bool, prefix, raw string) bool {
	return got[prefix+sectionOf(raw)+"."+SnakeCase(raw)]
}

// sectionOf 按默认白名单的分组推断 section（Tcp / TcpExt）。
func sectionOf(raw string) string {
	switch raw {
	case "ListenOverflows", "ListenDrops", "TCPTimeouts", "TCPLostRetransmit",
		"PruneCalled", "OfoPruned":
		return "tcp_ext"
	}
	return "tcp"
}

func TestSnakeCase(t *testing.T) {
	cases := map[string]string{
		"ActiveOpens":         "active_opens",
		"PassiveOpens":        "passive_opens",
		"AttemptFails":        "attempt_fails",
		"EstabResets":         "estab_resets",
		"CurrEstab":           "curr_estab",
		"InSegs":              "in_segs",
		"OutSegs":             "out_segs",
		"RetransSegs":         "retrans_segs",
		"InErrs":              "in_errs",
		"OutRsts":             "out_rsts",
		"ListenOverflows":     "listen_overflows",
		"ListenDrops":         "listen_drops",
		"TCPTimeouts":         "tcp_timeouts",
		"TCPLostRetransmit":   "tcp_lost_retransmit",
		"PruneCalled":         "prune_called",
		"OfoPruned":           "ofo_pruned",
		"RtoAlgorithm":        "rto_algorithm",
	}
	for in, want := range cases {
		if got := SnakeCase(in); got != want {
			t.Errorf("SnakeCase(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNetstatTask_FilterByRawName(t *testing.T) {
	cfg := &config.AppConfig{}
	cfg.Filters = map[string]matcher.FilterSpec{
		"netstat": {Excluded: []string{"^ListenOverflows$"}},
	}
	task := NewNetstatTask(cfg)
	sections, _ := ParseNetstat(netstatFixture)
	got := map[string]bool{}
	for _, m := range task.ToMetrics(sections, 1) {
		got[m.Name] = true
	}
	if got["kernel_monitor.netstat.tcp_ext.listen_overflows"] {
		t.Errorf("excluded ListenOverflows must be dropped")
	}
	if !got["kernel_monitor.netstat.tcp.active_opens"] {
		t.Errorf("other defaults must survive")
	}
}
