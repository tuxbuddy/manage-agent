package plugin

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// TestRunOnBootWaitsForStart 覆盖 #109：run_on_boot 插件不再在
// NewPluginManager 构造期拉起，而是推迟到 Start()——HTTP 模式下由
// httpreport.Run 在插件数据 socket 就绪后调用 Start()。
func TestRunOnBootWaitsForStart(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	marker := filepath.Join(execDir, "marker.log")
	execPath := writeMarkerPlugin(t, execDir, "demo", marker)
	yamlContent := "name: demo\n" +
		"cron: \"@every 1h\"\n" +
		"exec_path: " + execPath + "\n" +
		"timeout: 30\n" +
		"enable: true\n" +
		"run_on_boot: true\n"
	writePluginYAML(t, confDir, "demo.yaml", yamlContent)

	mgr, err := NewPluginManager(&config.Config{PluginsConfDir: confDir}, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	time.Sleep(250 * time.Millisecond)
	if got := countMarkerLines(t, marker); got != 0 {
		t.Fatalf("run_on_boot executed before Start(): %d lines", got)
	}
	mgr.Start()
	defer mgr.Stop()
	waitMarkerLines(t, marker, 1)
}

// TestSnapshotDoesNotReportExitedProcessAsRunning 覆盖 #109 附带的状态误报：
// 插件进程已以非零码退出但尚未被清理时，Snapshot 必须报 failed 而不是 running。
func TestSnapshotDoesNotReportExitedProcessAsRunning(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	execPath := filepath.Join(execDir, "fail.sh")
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}
	yamlContent := "name: demo\n" +
		"cron: \"@every 1h\"\n" +
		"exec_path: " + execPath + "\n" +
		"timeout: 30\n" +
		"enable: true\n" +
		"run_on_boot: true\n"
	writePluginYAML(t, confDir, "demo.yaml", yamlContent)

	mgr, err := NewPluginManager(&config.Config{PluginsConfDir: confDir}, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	mgr.Start()
	defer mgr.Stop()

	deadline := time.Now().Add(3 * time.Second)
	for {
		snap := mgr.Snapshot()
		if len(snap) == 1 && snap[0].LastExitCode != nil && *snap[0].LastExitCode != 0 {
			if snap[0].Status == "running" || snap[0].Running {
				t.Fatalf("exited plugin reported as running: %+v", snap[0])
			}
			if snap[0].Status != "failed" {
				t.Fatalf("status = %q, want failed", snap[0].Status)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("plugin did not exit in time, snapshot = %+v", snap)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
