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
    - peer_id: /dc1/ingress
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
		{"partial tls", "enabled: true\nnode_id: /a/b\nlinks:\n  - peer_id: /a\n    addr: 127.0.0.1:1\ntls:\n  ca_file: " + ca + "\n", "all be set"},
		{"no capability", "enabled: true\nnode_id: /a/b\n", "no links, ingress or expose"},
		{"dup expose", "enabled: true\nnode_id: /a/b\nexpose:\n  - name: http\n    addr: 127.0.0.1:1\n  - name: http\n    addr: 127.0.0.1:2\n", "duplicate service"},
		{"bad expose addr", "enabled: true\nnode_id: /a/b\nexpose:\n  - name: http\n    addr: 127.0.0.1\n", "addr"},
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
