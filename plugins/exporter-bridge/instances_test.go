package main

import (
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/exporter-bridge/bridge"
)

// TestLoadShippedConfig 加载与插件同仓交付的 app.conf.yml + conf/*.yml，
// 校验五个实例的落地形态（#96/#98/#99/#100/#101）与默认关纪律。
func TestLoadShippedConfig(t *testing.T) {
	cfg, err := bridge.Load("app.conf.yml", "conf")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.App.PushIntervalSec != 60 {
		t.Errorf("push_interval = %v, want 60", cfg.App.PushIntervalSec)
	}
	byName := map[string]*bridge.Exporter{}
	for _, e := range cfg.Exporters {
		byName[e.Name] = e
	}
	wantNames := []string{"node_exporter", "blackbox_exporter", "nvidia_gpu_exporter", "ipmi_exporter", "process_exporter"}
	if len(cfg.Exporters) != len(wantNames) {
		t.Fatalf("exporters = %d, want %d (%v)", len(cfg.Exporters), len(wantNames), wantNames)
	}
	for _, n := range wantNames {
		e, ok := byName[n]
		if !ok {
			t.Fatalf("exporter %q missing", n)
		}
		if e.Enabled {
			t.Errorf("exporter %q enabled = true, want false (default off)", n)
		}
	}

	// #96 node_exporter：disable-defaults + 白名单 collectors + 回环绑定 +
	// gomaxprocs=1 + disable-exporter-metrics
	node := byName["node_exporter"]
	if node.Exec == nil || node.Port != 9101 {
		t.Fatalf("node_exporter exec/port wrong: %+v", node)
	}
	args := node.Exec.Args
	if !contains(args, "--collector.disable-defaults") {
		t.Errorf("node_exporter args lack --collector.disable-defaults")
	}
	for _, c := range []string{"timex", "cpufreq", "softnet", "softirqs", "bonding", "ethtool",
		"filefd", "entropy", "tainted", "processes", "stat", "zoneinfo", "meminfo_numa"} {
		if !contains(args, "--collector."+c) {
			t.Errorf("node_exporter args lack --collector.%s", c)
		}
	}
	if !contains(args, "--web.listen-address=127.0.0.1:9101") {
		t.Errorf("node_exporter args lack loopback bind")
	}
	if !contains(args, "--runtime.gomaxprocs=1") || !contains(args, "--web.disable-exporter-metrics") {
		t.Errorf("node_exporter args lack resource discipline flags: %v", args)
	}
	if reason := node.Validate(&cfg.Bridge); reason != nil {
		t.Errorf("node_exporter Validate = %+v, want nil (would start when enabled)", reason)
	}

	// #98 blackbox：probes 默认空 = 不拨测；D2 默认 module 集见注释
	bb := byName["blackbox_exporter"]
	if len(bb.Probes) != 0 {
		t.Errorf("blackbox probes = %d, want 0 (no probing by default)", len(bb.Probes))
	}
	if !contains(bb.Exec.Args, "--web.listen-address=127.0.0.1:9115") {
		t.Errorf("blackbox args lack loopback bind")
	}
	if reason := bb.Validate(&cfg.Bridge); reason != nil {
		t.Errorf("blackbox Validate = %+v, want nil", reason)
	}

	// #99 nvidia：能力探测 file(/proc/driver/nvidia) 或 command(nvidia-smi)
	nv := byName["nvidia_gpu_exporter"]
	if nv.Requires == nil || len(nv.Requires.AnyOf) != 2 {
		t.Errorf("nvidia requires wrong: %+v", nv.Requires)
	} else {
		if nv.Requires.AnyOf[0].Kind != "file" || nv.Requires.AnyOf[0].Value != "/proc/driver/nvidia" {
			t.Errorf("nvidia requires[0] wrong: %+v", nv.Requires.AnyOf[0])
		}
		if nv.Requires.AnyOf[1].Kind != "command" || nv.Requires.AnyOf[1].Value != "nvidia-smi" {
			t.Errorf("nvidia requires[1] wrong: %+v", nv.Requires.AnyOf[1])
		}
	}
	if reason := nv.Validate(&cfg.Bridge); reason != nil {
		t.Errorf("nvidia Validate = %+v, want nil", reason)
	}

	// #100 ipmi：能力探测 glob(/dev/ipmi*)
	ipmi := byName["ipmi_exporter"]
	if ipmi.Requires == nil || len(ipmi.Requires.AnyOf) != 1 ||
		ipmi.Requires.AnyOf[0].Kind != "glob" || ipmi.Requires.AnyOf[0].Value != "/dev/ipmi*" {
		t.Errorf("ipmi requires wrong: %+v", ipmi.Requires)
	}
	if reason := ipmi.Validate(&cfg.Bridge); reason != nil {
		t.Errorf("ipmi Validate = %+v, want nil", reason)
	}

	// #101 process-exporter：require_groups + groups 默认空 → groups_empty
	proc := byName["process_exporter"]
	if !proc.RequireGroups || len(proc.Groups) != 0 {
		t.Errorf("process require_groups/groups wrong: %+v %+v", proc.RequireGroups, proc.Groups)
	}
	reason := proc.Validate(&cfg.Bridge)
	if reason == nil || reason.Code != bridge.ReasonGroupsEmpty {
		t.Errorf("process Validate = %+v, want groups_empty (default empty -> unsupported)", reason)
	}
}
