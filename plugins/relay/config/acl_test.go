package config

import (
	"strings"
	"testing"
)

func TestParseACLAndAuditConfig(t *testing.T) {
	base := "enabled: true\nnode_id: /a\nlisten: 127.0.0.1:0\nexpose:\n  - name: http\n    addr: 127.0.0.1:1\n"
	cfg, err := Parse([]byte(base + "acl:\n  enabled: true\n  rules:\n    - source_prefix: /a\n      target_prefix: /a/b\n      services: [http]\n      action: allow\naudit:\n  enabled: true\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !cfg.ACL.Enabled || len(cfg.ACL.Rules) != 1 || !cfg.ACL.Rules[0].IsEnabled() || !cfg.Audit.Enabled {
		t.Fatalf("config = %+v", cfg)
	}
	for _, bad := range []string{
		"acl:\n  enabled: true\n  rules:\n    - source_prefix: bad\n      target_prefix: /a/b\n      action: allow\n",
		"acl:\n  enabled: true\n  rules:\n    - source_prefix: /a\n      target_prefix: /a/b\n      action: maybe\n",
		"acl:\n  enabled: true\n  rules:\n    - source_prefix: /a\n      target_prefix: /a/b\n      services: ['']\n      action: allow\n",
	} {
		if _, err := Parse([]byte(base + bad)); err == nil || !strings.Contains(err.Error(), "acl") {
			t.Fatalf("bad ACL accepted or wrong error: %v (%s)", err, bad)
		}
	}
}
