package kernel

import (
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
)

// memoryEventsFixture 是真实形态的 cgroup v2 memory.events 样本，
// 含内核扩展字段 watermark_inc（默认白名单外）。
const memoryEventsFixture = `low 0
high 12
max 345
oom 0
oom_kill 2
oom_group_kill 0
watermark_inc 7
`

func TestMemoryEvents_DefaultWhitelist(t *testing.T) {
	cfg := &config.AppConfig{}
	task := NewMemoryEventsTask(cfg)

	got := map[string]bool{}
	for _, m := range task.ToMetrics(memoryEventsFixture, 1) {
		got[m.Name] = true
	}
	for _, ev := range DefaultMemoryEvents {
		if !got["kernel_monitor.memory_events."+ev] {
			t.Errorf("default event %s missing, got %v", ev, got)
		}
	}
	// 内核扩展字段默认不产出
	if got["kernel_monitor.memory_events.watermark_inc"] {
		t.Errorf("watermark_inc must be dropped by default whitelist")
	}
	if len(got) != len(DefaultMemoryEvents) {
		t.Errorf("emitted %d, want %d", len(got), len(DefaultMemoryEvents))
	}
}

func TestMemoryEvents_Values(t *testing.T) {
	cfg := &config.AppConfig{}
	task := NewMemoryEventsTask(cfg)
	metrics := task.ToMetrics(memoryEventsFixture, 42)
	byName := map[string]float64{}
	for _, m := range metrics {
		if m.TsNs != 42 {
			t.Errorf("TsNs = %d, want 42", m.TsNs)
		}
		byName[m.Name] = *m.NumValue
	}
	if byName["kernel_monitor.memory_events.oom_kill"] != 2 {
		t.Errorf("oom_kill = %v, want 2", byName["kernel_monitor.memory_events.oom_kill"])
	}
	if byName["kernel_monitor.memory_events.high"] != 12 {
		t.Errorf("high = %v, want 12", byName["kernel_monitor.memory_events.high"])
	}
}

func TestMemoryEvents_FullSetViaConfig(t *testing.T) {
	cfg := &config.AppConfig{}
	cfg.Filters = map[string]matcher.FilterSpec{
		"memory_events": {Included: []string{".*"}},
	}
	task := NewMemoryEventsTask(cfg)
	got := map[string]bool{}
	for _, m := range task.ToMetrics(memoryEventsFixture, 1) {
		got[m.Name] = true
	}
	if !got["kernel_monitor.memory_events.watermark_inc"] {
		t.Errorf("full set should include extension fields, got %v", got)
	}
}
