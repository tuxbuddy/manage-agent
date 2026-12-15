package config

import (
	"os"
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
)

// TestBuildFilter_DefaultWhitelistAnchored 默认白名单按**精确字段**生效：
// 锚点包裹防止子串误放行（nr_dirty 不得命中 nr_dirty_background_threshold）。
func TestBuildFilter_DefaultWhitelistAnchored(t *testing.T) {
	cfg := &AppConfig{}
	f := cfg.BuildFilter("vmstat", []string{"nr_dirty", "pgfault"})

	if !f.Allow("nr_dirty") {
		t.Errorf("nr_dirty should pass default whitelist")
	}
	if f.Allow("nr_dirty_background_threshold") {
		t.Errorf("anchored default must not substring-match nr_dirty_background_threshold")
	}
	if f.Allow("nr_free_pages") {
		t.Errorf("field outside default whitelist must be dropped")
	}
}

// TestBuildFilter_ConfigOverridesDefaults 配置 included 覆盖默认白名单
// （全集显式开），excluded 叠加且优先。
func TestBuildFilter_ConfigOverridesDefaults(t *testing.T) {
	cfg := &AppConfig{}
	cfg.Filters = map[string]matcher.FilterSpec{
		"vmstat": {Included: []string{".*"}, Excluded: []string{"^nr_shmem$"}},
	}
	f := cfg.BuildFilter("vmstat", []string{"nr_dirty"})

	if !f.Allow("nr_free_pages") {
		t.Errorf("config included .* should allow any field")
	}
	if f.Allow("nr_shmem") {
		t.Errorf("excluded must win over included")
	}
}

// TestBuildFilter_InvalidPatternFailsOpen 坏正则 fail-open：
// 返回 nil（全放行）并打日志，不阻塞采集。
func TestBuildFilter_InvalidPatternFailsOpen(t *testing.T) {
	cfg := &AppConfig{}
	cfg.Filters = map[string]matcher.FilterSpec{
		"vmstat": {Included: []string{"["}},
	}
	if f := cfg.BuildFilter("vmstat", []string{"nr_dirty"}); f != nil {
		t.Errorf("invalid pattern should fail open to nil filter, got %v", f)
	}
}

// TestNewAppConfig_Defaults 缺省补齐：tick/push/io 上下限。
func TestNewAppConfig_Defaults(t *testing.T) {
	path := t.TempDir() + "/app.conf.yml"
	content := "app:\n  log_level: debug\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if cfg.App.TickInterval != DefaultTickInterval || cfg.App.PushInterval != DefaultPushInterval {
		t.Errorf("app defaults wrong: %+v", cfg.App)
	}
	if cfg.IO.TopK != DefaultIOTopK || cfg.IO.MaxGroups != DefaultIOMaxGroups {
		t.Errorf("io defaults wrong: %+v", cfg.IO)
	}
}

// TestNewAppConfig_TimexDefaults #87 timex 双门：enabled=false（默认）不补
// interval、不注册；enabled=true 且未配 interval 补缺省 10s。
func TestNewAppConfig_TimexDefaults(t *testing.T) {
	path := t.TempDir() + "/app.conf.yml"
	content := "app:\n  log_level: debug\ntimex:\n  enabled: false\n  interval: 10\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if cfg.Timex.Enabled {
		t.Error("timex.enabled must default false")
	}
	if cfg.Timex.Interval != 10 {
		t.Errorf("disabled timex explicit interval = %d, want 10", cfg.Timex.Interval)
	}

	content = "app:\n  log_level: debug\ntimex:\n  enabled: true\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err = NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if !cfg.Timex.Enabled || cfg.Timex.Interval != DefaultTimexInterval {
		t.Errorf("enabled timex defaults wrong: %+v", cfg.Timex)
	}
}

// TestNewAppConfig_CpufreqDefaults #91 cpufreq 双门：默认关不补 interval；
// enabled=true 未配 interval 补缺省 10s。
func TestNewAppConfig_CpufreqDefaults(t *testing.T) {
	path := t.TempDir() + "/app.conf.yml"
	content := "app:\n  log_level: debug\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if cfg.Cpufreq.Enabled {
		t.Error("cpufreq.enabled must default false")
	}

	content = "app:\n  log_level: debug\ncpufreq:\n  enabled: true\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err = NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if !cfg.Cpufreq.Enabled || cfg.Cpufreq.Interval != DefaultCpufreqInterval {
		t.Errorf("enabled cpufreq defaults wrong: %+v", cfg.Cpufreq)
	}
}

// TestNewAppConfig_HostBasicsDefaults #93 host_basics 双门：默认关不补
// interval；enabled=true 未配 interval 补缺省 10s。
func TestNewAppConfig_HostBasicsDefaults(t *testing.T) {
	path := t.TempDir() + "/app.conf.yml"
	content := "app:\n  log_level: debug\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if cfg.HostBasics.Enabled {
		t.Error("host_basics.enabled must default false")
	}

	content = "app:\n  log_level: debug\nhost_basics:\n  enabled: true\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err = NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if !cfg.HostBasics.Enabled || cfg.HostBasics.Interval != DefaultHostBasicsInterval {
		t.Errorf("enabled host_basics defaults wrong: %+v", cfg.HostBasics)
	}
}

// TestNewAppConfig_NumaDefaults #94 numa 双门：默认关不补 interval；
// enabled=true 未配 interval 补缺省 10s。
func TestNewAppConfig_NumaDefaults(t *testing.T) {
	path := t.TempDir() + "/app.conf.yml"
	content := "app:\n  log_level: debug\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if cfg.Numa.Enabled {
		t.Error("numa.enabled must default false")
	}

	content = "app:\n  log_level: debug\nnuma:\n  enabled: true\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err = NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if !cfg.Numa.Enabled || cfg.Numa.Interval != DefaultNumaInterval {
		t.Errorf("enabled numa defaults wrong: %+v", cfg.Numa)
	}
}

// TestNewAppConfig_SoftnetDefaults #90 softnet 双门：默认关不补 interval；
// enabled=true 未配 interval 补缺省 10s。
func TestNewAppConfig_SoftnetDefaults(t *testing.T) {
	path := t.TempDir() + "/app.conf.yml"
	content := "app:\n  log_level: debug\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if cfg.Softnet.Enabled {
		t.Error("softnet.enabled must default false")
	}

	content = "app:\n  log_level: debug\nsoftnet:\n  enabled: true\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err = NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if !cfg.Softnet.Enabled || cfg.Softnet.Interval != DefaultSoftnetInterval {
		t.Errorf("enabled softnet defaults wrong: %+v", cfg.Softnet)
	}
}

// TestNewAppConfig_DelayacctDefaults #86 delayacct 双门：默认关不补缺省值；
// enabled=true 未配置时补 interval 15s / max_tasks 2048。
func TestNewAppConfig_DelayacctDefaults(t *testing.T) {
	path := t.TempDir() + "/app.conf.yml"
	content := "app:\n  log_level: debug\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if cfg.Delayacct.Enabled {
		t.Error("delayacct.enabled must default false")
	}

	content = "app:\n  log_level: debug\ndelayacct:\n  enabled: true\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err = NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if !cfg.Delayacct.Enabled || cfg.Delayacct.Interval != DefaultDelayacctInterval {
		t.Errorf("enabled delayacct defaults wrong: %+v", cfg.Delayacct)
	}
	if cfg.Delayacct.MaxTasks != DefaultDelayacctMaxTasks {
		t.Errorf("delayacct max_tasks default = %d, want %d", cfg.Delayacct.MaxTasks, DefaultDelayacctMaxTasks)
	}
}

// TestNewAppConfig_ContainerAttributionAndNetExtDefaults：容器归属默认
// false + 基数上限缺省对齐 #69；#85 四个网络补面开关开启时才补缺省
// interval=10，默认关保持未注册。
func TestNewAppConfig_ContainerAttributionAndNetExtDefaults(t *testing.T) {
	path := t.TempDir() + "/app.conf.yml"
	content := "app:\n  log_level: debug\ncontainer_attribution:\n  enabled: false\nnet:\n  conntrack:\n    enabled: false\n    interval: 10\n  qdisc:\n    enabled: true\n  hw_drop:\n    enabled: true\n    interval: 5\n  rdma_link:\n    enabled: true\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := NewAppConfig(path)
	if err != nil {
		t.Fatalf("NewAppConfig: %v", err)
	}
	if cfg.ContainerAttribution.Enabled {
		t.Error("container_attribution.enabled must default false")
	}
	if cfg.ContainerAttribution.TopK != DefaultContainerTopK ||
		cfg.ContainerAttribution.MaxGroups != DefaultContainerMaxGroups ||
		cfg.ContainerAttribution.MaxDepth != DefaultContainerMaxDepth {
		t.Errorf("container attribution defaults wrong: %+v", cfg.ContainerAttribution)
	}
	if cfg.Net.Conntrack.Enabled {
		t.Error("net.conntrack.enabled must stay false")
	}
	// 默认关的 conntrack 保留显式 interval，不被改写。
	if cfg.Net.Conntrack.Interval != 10 {
		t.Errorf("disabled conntrack interval = %d, want 10", cfg.Net.Conntrack.Interval)
	}
	if !cfg.Net.Qdisc.Enabled || cfg.Net.Qdisc.Interval != DefaultNetExtInterval {
		t.Errorf("qdisc enabled default interval wrong: %+v", cfg.Net.Qdisc)
	}
	if cfg.Net.HwDrop.Interval != 5 {
		t.Errorf("hw_drop explicit interval = %d, want 5", cfg.Net.HwDrop.Interval)
	}
	if !cfg.Net.RdmaLink.Enabled || cfg.Net.RdmaLink.Interval != DefaultNetExtInterval {
		t.Errorf("rdma_link enabled default interval wrong: %+v", cfg.Net.RdmaLink)
	}
}
