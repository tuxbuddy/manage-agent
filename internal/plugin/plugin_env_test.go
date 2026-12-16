package plugin

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// 插件子进程必须能通过 MANAGE_PLUGIN_CONFIG 拿到自己的清单绝对路径（r31）：
// relay 等插件据此读取清单内的自定义配置段，无需在 args 里烘焙绝对路径。
func TestRunPluginPassesManifestPathEnv(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	outFile := filepath.Join(t.TempDir(), "env.txt")
	script := filepath.Join(execDir, "env.sh")
	scriptBody := "#!/bin/sh\nprintf '%s' \"$MANAGE_PLUGIN_CONFIG\" > " + outFile + "\nsleep 1\n"
	if err := os.WriteFile(script, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(confDir, "demo.yaml")
	writePluginYAML(t, confDir, "demo.yaml", `name: demo
mode: daemon
exec_path: `+script+`
enable: true
run_on_boot: true
`)
	mgr, err := NewPluginManager(&config.Config{PluginsConfDir: confDir}, logx.Nop())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	plugin := mgr.AllPlugins["demo"]
	if plugin == nil {
		t.Fatal("plugin not loaded")
	}
	rp, err := mgr.RunPlugin(plugin)
	if err != nil {
		t.Fatalf("RunPlugin: %v", err)
	}
	defer func() { _ = rp.Stop() }()
	waitFor(t, 3*time.Second, func() bool {
		data, err := os.ReadFile(outFile)
		return err == nil && len(data) > 0
	}, "MANAGE_PLUGIN_CONFIG file written")
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != manifest {
		t.Fatalf("MANAGE_PLUGIN_CONFIG = %q, want %q", string(data), manifest)
	}
}
