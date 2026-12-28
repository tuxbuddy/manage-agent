package plugin

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"gopkg.in/yaml.v3"
)

// Load the exact shipped manifest except for the isolated executable path and
// the two switches under test. Never start a collector.
func TestSecuritySensorNotScheduledByDefault(t *testing.T) {
	data, err := os.ReadFile("../testdata/c06/security_sensor.yml")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != "1864e5de6501fe03e3128861dc82ef7c89ad9fac5bd566f308ad9411b19a4670" {
		t.Fatal("review the new security-sensor manifest")
	}
	path := filepath.Join(t.TempDir(), "sensor")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ outer, inner bool }{{}, {false, true}, {true, false}, {true, true}} {
		conf := t.TempDir()
		s := strings.Replace(string(data), "/opt/manage-agent/plugins/security_sensor/security_sensor", path, 1)
		s = strings.Replace(s, "\nenable: false\n", fmt.Sprintf("\nenable: %t\n", tc.outer), 1)
		s = strings.Replace(s, "\n  enabled: false\n", fmt.Sprintf("\n  enabled: %t\n", tc.inner), 1)
		var p Plugin
		if err := yaml.Unmarshal([]byte(s), &p); err != nil {
			t.Fatal(err)
		}
		if p.Enable != tc.outer || !p.IsDaemon() || p.Name != "security-sensor" || p.Version != "v1.0.0" {
			t.Fatalf("unexpected manifest for %+v", tc)
		}
		writePluginYAML(t, conf, "security_sensor.yml", s)
		m, err := NewPluginManager(&config.Config{PluginsConfDir: conf}, newTestLogger())
		if err != nil {
			t.Fatal(err)
		}
		_, ok := m.Plugins[p.Name]
		if ok != tc.outer {
			t.Fatalf("unexpected supervisor selection for %+v", tc)
		}
	}
}
