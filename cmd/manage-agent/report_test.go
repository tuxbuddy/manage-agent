package main

import (
	"testing"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// TestSelfUpdateReporterEnabled 覆盖补报启动门：
// HTTP 控制面模式 + report_to_control_plane 同时满足才启动。
func TestSelfUpdateReporterEnabled(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*config.Config)
		want   bool
	}{
		{"both on", func(c *config.Config) {
			c.ControlPlane.Enabled = true
			c.SelfUpdate.ReportToControlPlane = true
		}, true},
		{"control plane off", func(c *config.Config) {
			c.SelfUpdate.ReportToControlPlane = true
		}, false},
		{"report off", func(c *config.Config) {
			c.ControlPlane.Enabled = true
			c.SelfUpdate.ReportToControlPlane = false
		}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			c.mutate(cfg)
			if got := selfUpdateReporterEnabled(cfg); got != c.want {
				t.Fatalf("enabled = %v, want %v", got, c.want)
			}
		})
	}
	if selfUpdateReporterEnabled(nil) {
		t.Fatal("nil config must not enable reporting")
	}
}

// TestDefaultReportToControlPlane 确认缺省值：事件补报默认开启（规格 §10）。
func TestDefaultReportToControlPlane(t *testing.T) {
	if !config.DefaultConfig().SelfUpdate.ReportToControlPlane {
		t.Fatal("default report_to_control_plane should be true")
	}
}
