package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseManifestForm(t *testing.T) {
	raw := []byte(`
name: relay
mode: daemon
enable: true
relay:
  enabled: true
  node_id: /dc1/zone-b/relay-b
  listen: 127.0.0.1:9443
  links:
    - peer_id: /dc1/zone-b
      addr: 127.0.0.1:9444
  expose:
    - name: http
      addr: 127.0.0.1:18081
  limits:
    max_streams: 8
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.NodeID != "/dc1/zone-b/relay-b" || !cfg.Enabled {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	if cfg.Links[0].Dial != DialSelf {
		t.Errorf("default dial = %q, want self", cfg.Links[0].Dial)
	}
	if cfg.Limits.HopLimit != DefaultHopLimit || cfg.Limits.OpenTimeoutMs != DefaultOpenTimeoutMs {
		t.Errorf("defaults not applied: %+v", cfg.Limits)
	}
	if cfg.Limits.MaxStreams != 8 {
		t.Errorf("explicit max_streams lost: %+v", cfg.Limits)
	}
}

func TestParseStandaloneForm(t *testing.T) {
	raw := []byte(`
enabled: true
node_id: /a/b
listen: 127.0.0.1:0
ingress:
  - listen: 127.0.0.1:18090
    target: /a/b/c
    service: http
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.NodeID != "/a/b" || len(cfg.Ingress) != 1 || cfg.Ingress[0].Service != "http" {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
}

// 默认关零开销不变式：enabled=false 时不补任何限额缺省值，也不因半成品配置报错。
func TestDisabledKeepsZeroValuesAndSkipsValidation(t *testing.T) {
	cfg, err := Parse([]byte(`enabled: false`))
	if err != nil {
		t.Fatalf("disabled config should parse: %v", err)
	}
	if cfg.Enabled {
		t.Fatal("enabled should default false")
	}
	if cfg.Limits.MaxStreams != 0 || cfg.Limits.HopLimit != 0 || cfg.Limits.OpenTimeoutMs != 0 {
		t.Errorf("disabled config should keep zero limits: %+v", cfg.Limits)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("disabled config should skip validation: %v", err)
	}
}

func TestE2EConfigValidation(t *testing.T) {
	dir := t.TempDir()
	caFile := filepath.Join(dir, "e2e-ca.crt")
	certFile := filepath.Join(dir, "e2e.crt")
	keyFile := filepath.Join(dir, "e2e.key")
	for _, p := range []string{caFile, certFile, keyFile} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	base := "enabled: true\nnode_id: /a/b\nlinks:\n  - peer_id: /a\n    addr: 127.0.0.1:1\n"

	// 默认关：普通入口/暴露配置可解析，不加载 e2e 证书。
	cfg, err := Parse([]byte(base + "expose:\n  - name: http\n    addr: 127.0.0.1:2\n"))
	if err != nil {
		t.Fatalf("e2e disabled parse: %v", err)
	}
	if cfg.E2E.Enabled {
		t.Fatal("e2e should default disabled")
	}

	// 条目级 e2e=true 但总开关关闭：明确拒绝，避免静默回退明文。
	for _, tc := range []struct {
		name string
		yaml string
		want string
	}{
		{"ingress", "ingress:\n  - listen: 127.0.0.1:18090\n    target: /a/b/c\n    service: http\n    e2e: true\n", "ingress[0].e2e requires e2e.enabled=true"},
		{"expose", "expose:\n  - name: http\n    addr: 127.0.0.1:2\n    e2e: true\n", "expose[0].e2e requires e2e.enabled=true"},
		{"missing tls", "e2e:\n  enabled: true\n", "e2e.tls: ca_file, cert_file and key_file must all be set"},
		{"missing server_name", "e2e:\n  enabled: true\n  tls:\n    ca_file: " + caFile + "\n    cert_file: " + certFile + "\n    key_file: " + keyFile + "\n", "e2e.tls.server_name is required"},
		{"missing file", "e2e:\n  enabled: true\n  tls:\n    ca_file: " + caFile + "\n    cert_file: " + certFile + "\n    key_file: " + filepath.Join(dir, "nope.key") + "\n    server_name: d.e2e\n", "e2e.tls.key_file"},
	} {
		if _, err := Parse([]byte(base + tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want contains %q", tc.name, err, tc.want)
		}
	}

	valid := base + "e2e:\n  enabled: true\n  tls:\n    ca_file: " + caFile + "\n    cert_file: " + certFile + "\n    key_file: " + keyFile + "\n    server_name: d.e2e\n" +
		"ingress:\n  - listen: 127.0.0.1:18090\n    target: /a/b/c\n    service: http\n    e2e: true\n" +
		"expose:\n  - name: http\n    addr: 127.0.0.1:2\n    e2e: true\n"
	cfg, err = Parse([]byte(valid))
	if err != nil {
		t.Fatalf("valid e2e config: %v", err)
	}
	if !cfg.E2E.Enabled || !cfg.Ingress[0].E2E || !cfg.Expose[0].E2E || cfg.E2E.TLS.ServerName != "d.e2e" {
		t.Fatalf("e2e config lost: %+v", cfg)
	}
}

func TestTelemetryDefaultsAndValidation(t *testing.T) {
	base := "enabled: true\nnode_id: /a/b\nlinks:\n  - peer_id: /a\n    addr: 127.0.0.1:1\n"
	// 开启遥测但未写 push_interval：补默认 60s。
	cfg, err := Parse([]byte(base + "telemetry:\n  enabled: true\n"))
	if err != nil {
		t.Fatalf("Parse telemetry default: %v", err)
	}
	if !cfg.Telemetry.Enabled || cfg.Telemetry.PushInterval != DefaultTelemetryPushInterval {
		t.Fatalf("telemetry defaults = %+v, want enabled + %s", cfg.Telemetry, DefaultTelemetryPushInterval)
	}
	// 关闭遥测：保持零开销，不补默认值、不校验周期（坏值也不阻塞启动）。
	cfgOff, err := Parse([]byte(base + "telemetry:\n  enabled: false\n  push_interval: not-a-duration\n"))
	if err != nil {
		t.Fatalf("disabled telemetry should skip validation: %v", err)
	}
	if cfgOff.Telemetry.Enabled {
		t.Fatalf("telemetry should default false: %+v", cfgOff.Telemetry)
	}
	// 开启遥测但周期非法：明确报错。
	for _, bad := range []string{"not-a-duration", "-1s", "0s"} {
		if _, err := Parse([]byte(base + "telemetry:\n  enabled: true\n  push_interval: " + bad + "\n")); err == nil || !strings.Contains(err.Error(), "telemetry.push_interval") {
			t.Fatalf("push_interval %q error = %v, want telemetry.push_interval", bad, err)
		}
	}
}

// 随包分发的种子配置必须可解析且默认关闭遥测（不因新增字段阻塞启动）。
func TestSeedConfigsParseWithTelemetryDisabled(t *testing.T) {
	for _, path := range []string{"../relay.yaml", "../app.conf.yml"} {
		cfg, err := LoadFile(path)
		if err != nil {
			t.Fatalf("LoadFile(%s): %v", path, err)
		}
		if cfg.Telemetry.Enabled {
			t.Fatalf("%s telemetry should default disabled: %+v", path, cfg.Telemetry)
		}
		if cfg.Telemetry.PushInterval != DefaultTelemetryPushInterval {
			t.Fatalf("%s telemetry.push_interval = %q, want %q", path, cfg.Telemetry.PushInterval, DefaultTelemetryPushInterval)
		}
		if cfg.E2E.Enabled {
			t.Fatalf("%s e2e should default disabled: %+v", path, cfg.E2E)
		}
		if cfg.HA.Enabled || cfg.HA.Failback {
			t.Fatalf("%s ha should default disabled/no-failback: %+v", path, cfg.HA)
		}
		if cfg.Limits.BandwidthMbps != 0 || cfg.Limits.IdleTimeoutMs != 0 {
			t.Fatalf("%s flow limits should default 0: %+v", path, cfg.Limits)
		}
	}
}

// TestHAConfigValidation 覆盖 manage-agent#104：默认关重复 peer_id 拒绝；开启后允许同一父
// 多条链路但 priority 必须唯一，且仅允许上游父链路 dial=self。
func TestHAConfigValidation(t *testing.T) {
	base := "enabled: true\nnode_id: /a/b\n"
	dupNoHA := base + "links:\n  - peer_id: /a\n    addr: 127.0.0.1:1\n  - peer_id: /a\n    addr: 127.0.0.1:2\n"
	if _, err := Parse([]byte(dupNoHA)); err == nil || !strings.Contains(err.Error(), "duplicate peer_id") {
		t.Fatalf("duplicate peer_id without ha enabled: err = %v, want duplicate peer_id", err)
	}
	valid := base + "ha:\n  enabled: true\n  failback: false\nlinks:\n" +
		"  - peer_id: /a\n    addr: 127.0.0.1:1\n    dial: self\n    priority: 0\n" +
		"  - peer_id: /a\n    addr: 127.0.0.1:2\n    dial: self\n    priority: 1\n"
	cfg, err := Parse([]byte(valid))
	if err != nil {
		t.Fatalf("valid HA config: %v", err)
	}
	if !cfg.HA.Enabled || cfg.HA.Failback || len(cfg.Links) != 2 || cfg.Links[1].Priority != 1 {
		t.Fatalf("HA config lost: %+v", cfg)
	}
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{"same priority", base + "ha:\n  enabled: true\nlinks:\n  - peer_id: /a\n    addr: 127.0.0.1:1\n    priority: 0\n  - peer_id: /a\n    addr: 127.0.0.1:2\n    priority: 0\n", "same priority"},
		{"descendant duplicate", base + "ha:\n  enabled: true\nlinks:\n  - peer_id: /a/b/c\n    addr: 127.0.0.1:1\n    priority: 0\n  - peer_id: /a/b/c\n    addr: 127.0.0.1:2\n    priority: 1\n", "upstream parent"},
		{"dial peer duplicate", base + "ha:\n  enabled: true\nlinks:\n  - peer_id: /a\n    addr: 127.0.0.1:1\n    dial: peer\n  - peer_id: /a\n    addr: 127.0.0.1:2\n    dial: peer\n    priority: 1\n", "requires dial=self"},
		{"negative priority", base + "ha:\n  enabled: true\nlinks:\n  - peer_id: /a\n    addr: 127.0.0.1:1\n    priority: -1\n", "priority must be >= 0"},
	}
	for _, tc := range cases {
		if _, err := Parse([]byte(tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want contains %q", tc.name, err, tc.want)
		}
	}
}

// TestFlowControlLimitsValidation 覆盖 manage-agent#105：bandwidth_mbps/idle_timeout_ms 默认 0、
// 负值拒绝、合法值回读。
func TestFlowControlLimitsValidation(t *testing.T) {
	base := "enabled: true\nnode_id: /a/b\nlinks:\n  - peer_id: /a\n    addr: 127.0.0.1:1\n"
	cfg, err := Parse([]byte(base))
	if err != nil {
		t.Fatalf("default limits parse: %v", err)
	}
	if cfg.Limits.BandwidthMbps != 0 || cfg.Limits.IdleTimeoutMs != 0 {
		t.Fatalf("flow limits default = %+v, want zeros", cfg.Limits)
	}
	for _, tc := range []struct{ name, yaml, want string }{
		{"negative bandwidth", base + "limits:\n  bandwidth_mbps: -1\n", "bandwidth_mbps"},
		{"nan bandwidth", base + "limits:\n  bandwidth_mbps: .nan\n", "bandwidth_mbps"},
		{"inf bandwidth", base + "limits:\n  bandwidth_mbps: .inf\n", "bandwidth_mbps"},
		{"negative idle", base + "limits:\n  idle_timeout_ms: -5\n", "idle_timeout_ms"},
	} {
		if _, err := Parse([]byte(tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want contains %q", tc.name, err, tc.want)
		}
	}
	cfg, err = Parse([]byte(base + "limits:\n  bandwidth_mbps: 2.5\n  idle_timeout_ms: 1500\n"))
	if err != nil {
		t.Fatalf("valid flow limits parse: %v", err)
	}
	if cfg.Limits.BandwidthMbps != 2.5 || cfg.Limits.IdleTimeoutMs != 1500 {
		t.Fatalf("flow limits parsed = %+v", cfg.Limits)
	}
}

func TestValidateRejects(t *testing.T) {
	tmp := t.TempDir()
	ca := filepath.Join(tmp, "ca.pem")
	if err := os.WriteFile(ca, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{"bad node_id", "enabled: true\nnode_id: a/b\nlinks:\n  - peer_id: /a\n    addr: 127.0.0.1:1\n", "node_id"},
		{"trailing slash", "enabled: true\nnode_id: /a/b/\nlinks:\n  - peer_id: /a\n    addr: 127.0.0.1:1\n", "node_id"},
		{"missing addr", "enabled: true\nnode_id: /a/b\nlinks:\n  - peer_id: /a\n", "addr is required"},
		{"bad dial", "enabled: true\nnode_id: /a/b\nlinks:\n  - peer_id: /a\n    addr: 127.0.0.1:1\n    dial: sideways\n", "dial must be"},
		{"self peer", "enabled: true\nnode_id: /a/b\nlinks:\n  - peer_id: /a/b\n    addr: 127.0.0.1:1\n", "must differ from node_id"},
		{"unrelated peer", "enabled: true\nnode_id: /a/b\nlinks:\n  - peer_id: /other/x\n    addr: 127.0.0.1:1\n", "ancestor or descendant"},
		{"partial tls", "enabled: true\nnode_id: /a/b\nlinks:\n  - peer_id: /a\n    addr: 127.0.0.1:1\ntls:\n  ca_file: " + ca + "\n", "all be set"},
		{"no capability", "enabled: true\nnode_id: /a/b\n", "no links, ingress or expose"},
		{"dup expose", "enabled: true\nnode_id: /a/b\nexpose:\n  - name: http\n    addr: 127.0.0.1:1\n  - name: http\n    addr: 127.0.0.1:2\n", "duplicate service"},
		{"bad expose addr", "enabled: true\nnode_id: /a/b\nexpose:\n  - name: http\n    addr: 127.0.0.1\n", "addr"},
		{"non-numeric port", "enabled: true\nnode_id: /a/b\nlinks:\n  - peer_id: /a\n    addr: 127.0.0.1:abc\n", "invalid port"},
		{"port out of range", "enabled: true\nnode_id: /a/b\nlinks:\n  - peer_id: /a\n    addr: 127.0.0.1:70000\n", "invalid port"},
		{"bad ingress target", "enabled: true\nnode_id: /a/b\ningress:\n  - listen: 127.0.0.1:1\n    target: bad\n    service: http\n", "target"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse error = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestTLSVerifyIdentityAndCRLValidation(t *testing.T) {
	dir := t.TempDir()
	write := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}
	caFile, certFile, keyFile, crlFile := write("ca.crt"), write("node.crt"), write("node.key"), write("crl.pem")
	base := func() *Config {
		return &Config{
			Enabled: true, NodeID: "/a/b",
			Links: []Link{{PeerID: "/a", Addr: "127.0.0.1:9", Dial: DialSelf}},
		}
	}

	cfg := base()
	cfg.TLS = TLSConfig{VerifyIdentity: true}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "verify_identity") {
		t.Fatalf("verify_identity without TLS err = %v", err)
	}
	cfg = base()
	cfg.TLS = TLSConfig{CRLFile: crlFile}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "crl_file") {
		t.Fatalf("crl_file without TLS err = %v", err)
	}
	cfg = base()
	cfg.TLS = TLSConfig{CAFile: caFile, CertFile: certFile, KeyFile: keyFile, VerifyIdentity: true, CRLFile: crlFile}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid verify_identity+CRL config: %v", err)
	}
	cfg = base()
	cfg.TLS = TLSConfig{CAFile: caFile, CertFile: certFile, KeyFile: keyFile, CRLFile: filepath.Join(dir, "missing.pem")}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "crl_file") {
		t.Fatalf("missing crl_file err = %v", err)
	}
	// 默认关闭：TLS 存在也不强制身份校验，行为与 r32 一致。
	cfg = base()
	cfg.TLS = TLSConfig{CAFile: caFile, CertFile: certFile, KeyFile: keyFile}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default verify_identity config: %v", err)
	}
	if cfg.TLS.VerifyIdentity {
		t.Fatal("VerifyIdentity must default false")
	}
}
