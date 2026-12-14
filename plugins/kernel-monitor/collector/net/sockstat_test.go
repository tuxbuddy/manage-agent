package net

import (
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
)

// sockstatFixture 是真实形态的 /proc/net/sockstat 样本。
const sockstatFixture = `TCP: inuse 34 orphan 2 tw 12 alloc 40 mem 58
UDP: inuse 8 mem 0
UDPLITE: inuse 0
RAW: inuse 1 mem 0
FRAG: 0 0
UNIX: inuse 412 orphan 0 tw 0 alloc 0 mem 0
`

func TestParseSockstat_Pairs(t *testing.T) {
	pairs, err := ParseSockstat(sockstatFixture)
	if err != nil {
		t.Fatalf("ParseSockstat: %v", err)
	}
	want := map[string]float64{
		"tcp.inuse": 34, "tcp.orphan": 2, "tcp.tw": 12, "tcp.alloc": 40, "tcp.mem": 58,
		"udp.inuse": 8, "udp.mem": 0,
		"udplite.inuse": 0,
		"raw.inuse":     1,
		"unix.inuse":    412,
	}
	for k, v := range want {
		if pairs[k] != v {
			t.Errorf("pairs[%q] = %v, want %v", k, pairs[k], v)
		}
	}
	// FRAG 行非 <proto>: 键值形态（0 0 有值但无 proto 字段对）——被跳过
	if _, ok := pairs["frag.0"]; ok {
		t.Errorf("FRAG line should not produce pairs, got %v", pairs)
	}
}

func TestSockstatTask_DefaultWhitelist(t *testing.T) {
	cfg := &config.AppConfig{}
	task := NewSockstatTask(cfg)
	pairs, err := ParseSockstat(sockstatFixture)
	if err != nil {
		t.Fatalf("ParseSockstat: %v", err)
	}
	got := map[string]bool{}
	for _, m := range task.ToMetrics(pairs, 1) {
		got[m.Name] = true
	}
	for _, key := range DefaultSockstatFields {
		if !got["kernel_monitor.sockstat."+key] {
			t.Errorf("default key %s missing, got %v", key, got)
		}
	}
	// 白名单外：unix.orphan / unix.tw / unix.alloc / unix.mem 不出
	for _, key := range []string{"unix.orphan", "unix.tw", "unix.alloc", "unix.mem"} {
		if got["kernel_monitor.sockstat."+key] {
			t.Errorf("non-whitelist key %s must be dropped", key)
		}
	}
	if len(got) != len(DefaultSockstatFields) {
		t.Errorf("emitted %d, want %d", len(got), len(DefaultSockstatFields))
	}
}

func TestSockstatTask_FilterConfig(t *testing.T) {
	cfg := &config.AppConfig{}
	cfg.Filters = map[string]matcher.FilterSpec{
		"sockstat": {Excluded: []string{"^tcp\\.tw$"}},
	}
	task := NewSockstatTask(cfg)
	pairs, _ := ParseSockstat(sockstatFixture)
	got := map[string]bool{}
	for _, m := range task.ToMetrics(pairs, 1) {
		got[m.Name] = true
	}
	if got["kernel_monitor.sockstat.tcp.tw"] {
		t.Errorf("excluded tcp.tw must be dropped")
	}
	if !got["kernel_monitor.sockstat.tcp.inuse"] {
		t.Errorf("other defaults must survive")
	}
}
