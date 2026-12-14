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
//（全集显式开），excluded 叠加且优先。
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
