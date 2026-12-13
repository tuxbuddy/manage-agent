package plugin

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/oekit/logx"
	"gopkg.in/yaml.v3"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// writeDaemonPlugin 落盘一个 daemon 插件配置并返回 Manager。
func writeDaemonPlugin(t *testing.T, confDir, execDir, name, script string, extra string) *Plugin {
	t.Helper()
	execPath := filepath.Join(execDir, name+".sh")
	if err := os.WriteFile(execPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write exec: %v", err)
	}
	yamlContent := `name: ` + name + `
mode: daemon
exec_path: ` + execPath + `
enable: true
run_on_boot: true
` + extra
	writePluginYAML(t, confDir, name+".yaml", yamlContent)
	return nil
}

// shortenDaemonTiming 把退避/熔断参数调小，返回还原函数。
func shortenDaemonTiming(t *testing.T, backoff, maxBackoff, stableWindow, breakerWindow time.Duration, threshold int) {
	t.Helper()
	origInitial, origMax := daemonBackoffInitial, daemonBackoffMax
	origStable, origWindow := daemonStableWindow, daemonBreakerWindow
	origThreshold := daemonBreakerThreshold
	daemonBackoffInitial, daemonBackoffMax = backoff, maxBackoff
	daemonStableWindow, daemonBreakerWindow = stableWindow, breakerWindow
	daemonBreakerThreshold = threshold
	t.Cleanup(func() {
		daemonBackoffInitial, daemonBackoffMax = origInitial, origMax
		daemonStableWindow, daemonBreakerWindow = origStable, origWindow
		daemonBreakerThreshold = origThreshold
	})
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s: %s", timeout, msg)
}

// waitScriptFDs 等待脚本解释器打开脚本 fd（bash=255 / dash,busybox=10）。
// cmd.Start 返回后子进程可能尚未 exec 完，/proc/<pid>/exe 与脚本 fd 都可能
// 还不存在——身份核验（verifyProcessIdentity）在此之前必然失败，所以
// 停机类测试必须先等解释器就绪，消除启动竞态。仅 Linux 有意义。
func waitScriptFDs(t *testing.T, pid int) {
	t.Helper()
	if runtime.GOOS != "linux" {
		return
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, fd := range scriptFDs {
			if _, err := os.Readlink(fmt.Sprintf("%s/%d/fd/%s", procRoot, pid, fd)); err == nil {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("script fds of pid %d never appeared within 3s", pid)
}

// TestDaemonValidateMode 覆盖 Validate 的 mode 语义：
//   - daemon 模式 cron 可选、timeout 不被 7200 截断；
//   - cron 模式仍必须带 cron 且超上限被截断；
//   - 未知 mode 拒绝。
func TestDaemonValidateMode(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	execPath := filepath.Join(execDir, "long.sh")
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatalf("write exec: %v", err)
	}

	write := func(name, extra string) *Plugin {
		t.Helper()
		writePluginYAML(t, confDir, name+".yaml", "name: "+name+"\nexec_path: "+execPath+"\nenable: true\n"+extra)
		p := &Plugin{log: logx.Nop()}
		content, _ := os.ReadFile(filepath.Join(confDir, name+".yaml"))
		if err := loadPluginYAMLForTest(t, content, p); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if err := p.Validate(); err != nil {
			t.Fatalf("validate %s: %v", name, err)
		}
		return p
	}

	// daemon + 无 cron + timeout 99999：合法且不截断。
	p := write("daemon-long", "mode: daemon\ntimeout: 99999\n")
	if !p.IsDaemon() {
		t.Fatalf("IsDaemon() = false")
	}
	if p.Timeout != 99999 {
		t.Fatalf("daemon timeout clipped to %d; daemon must not be capped", p.Timeout)
	}

	// daemon + 熔断宽限默认值。
	if p.ShutdownGrace() != 10*time.Second {
		t.Fatalf("default shutdown grace = %s", p.ShutdownGrace())
	}

	// cron 模式缺 cron：拒绝。
	if err := (&Plugin{Name: "x", ExecPath: execPath, Mode: ModeCron, log: logx.Nop()}).Validate(); err == nil {
		t.Fatalf("cron-mode plugin without cron must be rejected")
	}

	// cron 模式超上限：截断。
	p2 := write("cron-long", "cron: \"@every 1m\"\ntimeout: 99999\n")
	if p2.Timeout != 7200 {
		t.Fatalf("cron timeout = %d, want clipped to 7200", p2.Timeout)
	}

	// 未知 mode：拒绝。
	if err := (&Plugin{Name: "x", ExecPath: execPath, Cron: "@every 1m", Mode: "supervisor", log: logx.Nop()}).Validate(); err == nil {
		t.Fatalf("unknown mode must be rejected")
	}
}

// loadPluginYAMLForTest 用 yaml.Unmarshal 复现 NewPluginManager 的解析路径。
func loadPluginYAMLForTest(t *testing.T, raw []byte, p *Plugin) error {
	t.Helper()
	return yaml.Unmarshal(raw, p)
}

// TestDaemonStartsAndKeepsRunning（验收：启动后不依赖 cron 触发即可持续
// 运行，且不会被 Timeout > 7200 截断或误杀）。
func TestDaemonStartsAndKeepsRunning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("process-group semantics differ on windows")
	}
	confDir := t.TempDir()
	execDir := t.TempDir()
	writeDaemonPlugin(t, confDir, execDir, "resident",
		"#!/bin/sh\nsleep 30\n", "timeout: 99999\n")

	mgr, err := NewPluginManager(&config.Config{PluginsConfDir: confDir}, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	if mgr.Plugins["resident"] == nil {
		t.Fatalf("daemon plugin not loaded (cron is optional for daemons)")
	}
	mgr.Start()
	defer mgr.Stop()

	// 启动且持续运行（超过退避窗口仍活着，说明没有被误杀/重启）。
	waitFor(t, 3*time.Second, func() bool {
		s := mgr.Snapshot()
		return len(s) == 1 && s[0].Running && s[0].Status == "running"
	}, "daemon should be running")
	time.Sleep(700 * time.Millisecond)
	s := mgr.Snapshot()
	if !s[0].Running || s[0].Status != "running" {
		t.Fatalf("daemon state changed: %+v", s[0])
	}
	if s[0].Mode != ModeDaemon {
		t.Fatalf("mode = %q, want %q", s[0].Mode, ModeDaemon)
	}
	if s[0].RestartCount != 0 {
		t.Fatalf("restart count = %d, want 0", s[0].RestartCount)
	}
}

// TestDaemonCrashRestartWithBackoff（验收：异常退出按退避策略自动重启）。
func TestDaemonCrashRestartWithBackoff(t *testing.T) {
	shortenDaemonTiming(t, 40*time.Millisecond, 120*time.Millisecond, time.Hour, time.Hour, 100)
	confDir := t.TempDir()
	execDir := t.TempDir()
	writeDaemonPlugin(t, confDir, execDir, "crasher",
		"#!/bin/sh\nexit 3\n", "")

	mgr, err := NewPluginManager(&config.Config{PluginsConfDir: confDir}, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	mgr.Start()
	defer mgr.Stop()

	// 崩溃后自动重启，重启次数持续增长；快照暴露 backoff/running 状态。
	waitFor(t, 5*time.Second, func() bool {
		return mgr.restartCount("crasher") >= 3
	}, "daemon should restart at least 3 times after crashes")
	s := mgr.Snapshot()
	if s[0].Status != "running" && s[0].Status != DaemonStateBackoff {
		t.Fatalf("status = %q, want running/backoff", s[0].Status)
	}
	if s[0].RestartCount < 3 {
		t.Fatalf("snapshot restart count = %d, want >= 3", s[0].RestartCount)
	}
}

// TestDaemonCrashloopBreaker（验收：连续崩溃触发熔断并在状态快照中可见）。
func TestDaemonCrashloopBreaker(t *testing.T) {
	shortenDaemonTiming(t, 20*time.Millisecond, 60*time.Millisecond, time.Hour, time.Hour, 3)
	confDir := t.TempDir()
	execDir := t.TempDir()
	writeDaemonPlugin(t, confDir, execDir, "loopie",
		"#!/bin/sh\nexit 1\n", "")

	mgr, err := NewPluginManager(&config.Config{PluginsConfDir: confDir}, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	mgr.Start()
	defer mgr.Stop()

	waitFor(t, 5*time.Second, func() bool {
		s := mgr.Snapshot()
		return len(s) == 1 && s[0].Status == DaemonStateCrashloop
	}, "daemon should enter crashloop state")

	// 熔断后不再自动重启：计数稳定。
	count := mgr.restartCount("loopie")
	time.Sleep(400 * time.Millisecond)
	if got := mgr.restartCount("loopie"); got != count {
		t.Fatalf("restart count changed after breaker opened: %d -> %d", count, got)
	}

	// 人工 RunNow 复位熔断并拉起一次（随后再次崩溃、回到退避而非熔断）。
	if err := mgr.RunNow("loopie"); err != nil {
		t.Fatalf("RunNow after breaker: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		s := mgr.Snapshot()
		return len(s) == 1 && (s[0].Status == DaemonStateBackoff || s[0].Status == DaemonStateRunning)
	}, "after manual start daemon should leave crashloop state")
}

// TestDaemonGracefulStopSIGTERM（验收：SIGTERM 后插件在约定时间内完成
// 清理并退出；超时未退出才进入强杀路径）。依赖 /proc 身份核验，仅 Linux。
func TestDaemonGracefulStopSIGTERM(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("graceful stop requires /proc identity verification")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skipf("sh is not installed")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	script := filepath.Join(dir, "graceful.sh")
	marker := filepath.Join(dir, "cleaned")
	// 捕获 SIGTERM：写清理标记（模拟卸载探针/flush 数据）后退出 0。
	if err := os.WriteFile(script, []byte("#!"+sh+"\ntrap 'echo cleaned > "+marker+"; exit 0' TERM\nwhile :; do sleep 0.1; done\n"), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	shortenDaemonTiming(t, time.Second, time.Second, time.Hour, time.Hour, 100)
	mgr := &Manager{
		Plugins:        map[string]*Plugin{},
		AllPlugins:     map[string]*Plugin{},
		RunningPlugins: map[string]*RunningPlugin{},
		daemons:        map[string]*daemonSupervisor{},
		records:        map[string]RunRecord{},
		log:            newTestLogger(),
	}
	p := &Plugin{Name: "graceful", ExecPath: script, Mode: ModeDaemon, ShutdownGraceSec: 5, log: logx.Nop()}
	rp, err := mgr.RunPlugin(p)
	if err != nil {
		t.Fatalf("RunPlugin: %v", err)
	}
	waitScriptFDs(t, rp.Pid) // 解释器就绪后再停机，消除启动竞态
	if err := rp.StopGracefully(p.ShutdownGrace()); err != nil {
		t.Fatalf("StopGracefully: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("cleanup marker missing; SIGTERM path not exercised: %v", err)
	}
	select {
	case <-rp.doneCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("plugin did not exit after graceful stop")
	}
}

// TestDaemonGracefulStopTimeoutFallsBackToKill（验收后半句：宽限期内未
// 退出才进入强杀路径）。仅 Linux。
func TestDaemonGracefulStopTimeoutFallsBackToKill(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("graceful stop requires /proc identity verification")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skipf("sh is not installed")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	// 忽略 SIGTERM：只能靠宽限超时后的 SIGKILL 收拾。
	script := filepath.Join(dir, "stubborn.sh")
	if err := os.WriteFile(script, []byte("#!"+sh+"\ntrap '' TERM\nwhile :; do sleep 0.1; done\n"), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	mgr := &Manager{
		Plugins:        map[string]*Plugin{},
		AllPlugins:     map[string]*Plugin{},
		RunningPlugins: map[string]*RunningPlugin{},
		daemons:        map[string]*daemonSupervisor{},
		records:        map[string]RunRecord{},
		log:            newTestLogger(),
	}
	p := &Plugin{Name: "stubborn", ExecPath: script, Mode: ModeDaemon, ShutdownGraceSec: 1, log: logx.Nop()}
	rp, err := mgr.RunPlugin(p)
	if err != nil {
		t.Fatalf("RunPlugin: %v", err)
	}
	waitScriptFDs(t, rp.Pid) // 解释器就绪后再停机，消除启动竞态
	started := time.Now()
	if err := rp.StopGracefully(p.ShutdownGrace()); err != nil {
		t.Fatalf("StopGracefully: %v", err)
	}
	if elapsed := time.Since(started); elapsed < p.ShutdownGrace() {
		t.Fatalf("fallback kill happened before grace elapsed: %s", elapsed)
	}
	select {
	case <-rp.doneCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("plugin survived SIGKILL fallback")
	}
}

// TestDaemonDisableStopsAndEnableRestarts（验收：enable=false 时 daemon
// 停止，运行中禁用会停止进程；重新启用后恢复运行）。仅 Linux（依赖
// /proc 身份核验的优雅停机）。
func TestDaemonDisableStopsAndEnableRestarts(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("disable/enable requires /proc identity verification for graceful stop")
	}
	confDir := t.TempDir()
	execDir := t.TempDir()
	writeDaemonPlugin(t, confDir, execDir, "toggle",
		"#!/bin/sh\nsleep 30\n", "shutdown_grace_sec: 2\n")

	mgr, err := NewPluginManager(&config.Config{PluginsConfDir: confDir}, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	mgr.Start()
	defer mgr.Stop()
	waitFor(t, 3*time.Second, func() bool {
		s := mgr.Snapshot()
		return len(s) == 1 && s[0].Running
	}, "daemon should start on boot")
	if rp := mgr.runningRP("toggle"); rp != nil {
		waitScriptFDs(t, rp.Pid)
	}

	if err := mgr.SetEnabled("toggle", false); err != nil {
		t.Fatalf("disable: %v", err)
	}
	// 停机窗口上限 = SIGTERM 宽限(2s) + SIGKILL 兜底等待(3s) + CI 慢调度余量。
	waitFor(t, 15*time.Second, func() bool {
		s := mgr.Snapshot()
		return len(s) == 1 && !s[0].Running && s[0].Status == "disabled"
	}, "daemon should be stopped after disable")

	if err := mgr.SetEnabled("toggle", true); err != nil {
		t.Fatalf("enable: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool {
		s := mgr.Snapshot()
		return len(s) == 1 && s[0].Running
	}, "daemon should restart after enable")
	if rp := mgr.runningRP("toggle"); rp != nil {
		waitScriptFDs(t, rp.Pid)
	}
}

// TestDaemonStopNowNoRestart（验收：显式停止后守护循环不得再自动重启）。
func TestDaemonStopNowNoRestart(t *testing.T) {
	shortenDaemonTiming(t, 30*time.Millisecond, 90*time.Millisecond, time.Hour, time.Hour, 100)
	confDir := t.TempDir()
	execDir := t.TempDir()
	writeDaemonPlugin(t, confDir, execDir, "stoppable",
		"#!/bin/sh\nsleep 30\n", "shutdown_grace_sec: 2\n")

	mgr, err := NewPluginManager(&config.Config{PluginsConfDir: confDir}, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	mgr.Start()
	defer mgr.Stop()
	waitFor(t, 3*time.Second, func() bool {
		s := mgr.Snapshot()
		return len(s) == 1 && s[0].Running
	}, "daemon should start on boot")
	if rp := mgr.runningRP("stoppable"); rp != nil {
		waitScriptFDs(t, rp.Pid)
	}

	_ = mgr.StopNow("stoppable") // darwin 上优雅停机因 /proc 缺失而失败，这里不阻塞断言
	if runtime.GOOS != "linux" {
		return
	}
	// 停机窗口上限 = SIGTERM 宽限(2s) + SIGKILL 兜底等待(3s) + CI 慢调度余量。
	waitFor(t, 15*time.Second, func() bool {
		s := mgr.Snapshot()
		return len(s) == 1 && !s[0].Running
	}, "daemon should be stopped")
	count := mgr.restartCount("stoppable")
	time.Sleep(300 * time.Millisecond)
	if got := mgr.restartCount("stoppable"); got != count {
		t.Fatalf("daemon restarted after explicit stop: %d -> %d", count, got)
	}
}

// runningRP 读取插件当前运行实例（测试辅助）。
func (m *Manager) runningRP(name string) *RunningPlugin {
	m.Lock.Lock()
	defer m.Lock.Unlock()
	return m.RunningPlugins[name]
}
