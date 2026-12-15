package main

import (
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/exporter-bridge/bridge"
)

// TestLoadInlineExporters 校验 app.conf.yml 内联 exporters 形态与缺省值补齐
// （测试同构用法；conf/*.yml 实例断言见 instances_test.go）。
func TestLoadInlineExporters(t *testing.T) {
	cfg := &bridge.AppConfig{}
	cfg.Bridge.DefaultMaxSeries = 777
	e := &bridge.Exporter{Name: "inline_demo", Endpoint: "http://127.0.0.1:9100"}
	cfg.Exporters = append(cfg.Exporters, e)
	if err := cfg.FillDefaults(); err != nil {
		t.Fatalf("FillDefaults: %v", err)
	}
	if e.ScrapePath != "/metrics" || e.IntervalSec != 30 || e.MaxSeries != 777 {
		t.Errorf("defaults not applied: %+v", e)
	}
	if e.ScrapeURL() != "http://127.0.0.1:9100/metrics" {
		t.Errorf("ScrapeURL = %q", e.ScrapeURL())
	}
	if e.BaseURL() != "http://127.0.0.1:9100" {
		t.Errorf("BaseURL = %q", e.BaseURL())
	}
	if err := cfg.FillDefaults(); err != nil {
		t.Errorf("second FillDefaults must be idempotent: %v", err)
	}
}

// TestLoadDuplicateNames 拒绝重名实例。
func TestLoadDuplicateNames(t *testing.T) {
	cfg := &bridge.AppConfig{}
	cfg.Exporters = append(cfg.Exporters,
		&bridge.Exporter{Name: "dup", Endpoint: "http://127.0.0.1:1"},
		&bridge.Exporter{Name: "dup", Endpoint: "http://127.0.0.1:2"})
	if err := cfg.FillDefaults(); err == nil {
		t.Errorf("FillDefaults(dup names) = nil, want error")
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
