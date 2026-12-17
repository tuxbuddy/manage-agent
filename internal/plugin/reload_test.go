package plugin

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

func TestManagerReloadRestartsSinglePluginInPlace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process-group semantics differ on windows")
	}
	confDir := t.TempDir()
	execDir := t.TempDir()
	execPath := filepath.Join(execDir, "reload.sh")
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatalf("write exec: %v", err)
	}
	manifest := func(timeout int, enable bool) string {
		enabled := "true"
		if !enable {
			enabled = "false"
		}
		return "name: reloadme\nmode: daemon\nexec_path: " + execPath +
			"\nenable: " + enabled + "\nrun_on_boot: true\nshutdown_grace_sec: 1\ntimeout: " + itoaTest(timeout) + "\n"
	}
	writePluginYAML(t, confDir, "reloadme.yaml", manifest(111, true))
	mgr, err := NewPluginManager(&config.Config{PluginsConfDir: confDir}, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	mgr.Start()
	defer mgr.Stop()
	waitFor(t, 3*time.Second, func() bool {
		s := mgr.Snapshot()
		return len(s) == 1 && s[0].Running && s[0].Timeout == 111
	}, "daemon should start")
	firstPID := mgr.Snapshot()[0].PID
	if firstPID == 0 {
		t.Fatal("first pid is 0")
	}

	// 修改配置后 Reload：只重启该插件进程，新配置生效，崩溃重启计数不增长。
	writePluginYAML(t, confDir, "reloadme.yaml", manifest(222, true))
	if err := mgr.Reload("reloadme"); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		s := mgr.Snapshot()
		return len(s) == 1 && s[0].Running && s[0].Timeout == 222 && s[0].PID != 0 && s[0].PID != firstPID
	}, "reloaded daemon should run with new pid and timeout")
	if rc := mgr.Snapshot()[0].RestartCount; rc != 0 {
		t.Fatalf("reload counted as crash restart: %d", rc)
	}
	secondPID := mgr.Snapshot()[0].PID

	// 非法配置不打断当前实例。
	writePluginYAML(t, confDir, "reloadme.yaml", "name: other\nmode: daemon\nexec_path: "+execPath+"\nenable: true\n")
	if err := mgr.Reload("reloadme"); err == nil {
		t.Fatal("reload with mismatched name must fail")
	}
	if s := mgr.Snapshot()[0]; !s.Running || s.PID != secondPID {
		t.Fatalf("failed reload disturbed running plugin: %+v", s)
	}

	// enable=false：热重载停止并禁用插件，不再拉起。
	writePluginYAML(t, confDir, "reloadme.yaml", manifest(222, false))
	if err := mgr.Reload("reloadme"); err != nil {
		t.Fatalf("Reload disable: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		s := mgr.Snapshot()
		return len(s) == 1 && !s[0].Enabled && !s[0].Running
	}, "disabled plugin should stop")
}

func itoaTest(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
