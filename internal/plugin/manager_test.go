package plugin

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/oekit/logx"

	ekitconfig "github.com/oekit/core/config"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// writePluginYAML 在指定目录下写入一个插件 yaml 文件。
func writePluginYAML(t *testing.T, dir, fileName, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, fileName), []byte(content), 0o644); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
}

func TestNewPluginManager_LoadValidPlugin(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	exec := filepath.Join(execDir, "demo.sh")
	if err := os.WriteFile(exec, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write exec: %v", err)
	}

	yaml := `name: demo
version: v1.0.0
cron: "*/5 * * * *"
exec_path: ` + exec + `
args: "--foo"
timeout: 60
enable: true
run_on_boot: false
`
	writePluginYAML(t, confDir, "demo.yaml", yaml)

	cfg := &config.Config{PluginsConfDir: confDir}
	mgr, err := NewPluginManager(cfg, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	if got := len(mgr.Plugins); got != 1 {
		t.Fatalf("Plugins size = %d, want 1", got)
	}
	if mgr.Plugins["demo"] == nil {
		t.Errorf("plugin demo missing in Plugins map")
	}
}

func TestNewPluginManager_SkipDisabledPlugin(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	exec := filepath.Join(execDir, "demo.sh")
	if err := os.WriteFile(exec, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write exec: %v", err)
	}

	yaml := `name: demo
version: v1.0.0
cron: "*/5 * * * *"
exec_path: ` + exec + `
timeout: 60
enable: false
run_on_boot: false
`
	writePluginYAML(t, confDir, "demo.yaml", yaml)

	cfg := &config.Config{PluginsConfDir: confDir}
	mgr, err := NewPluginManager(cfg, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	if got := len(mgr.Plugins); got != 0 {
		t.Errorf("disabled plugin should not be loaded, got %d", got)
	}
}

func TestNewPluginManager_InvalidPluginIsSkipped(t *testing.T) {
	// 缺少 exec_path 的插件 Validate 会失败，但应被跳过而不是中止整个加载流程。
	confDir := t.TempDir()
	execDir := t.TempDir()
	validExec := filepath.Join(execDir, "ok.sh")
	if err := os.WriteFile(validExec, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write exec: %v", err)
	}

	bad := `name: bad
cron: "*/5 * * * *"
enable: true
`
	good := `name: good
cron: "*/5 * * * *"
exec_path: ` + validExec + `
enable: true
`
	writePluginYAML(t, confDir, "bad.yaml", bad)
	writePluginYAML(t, confDir, "good.yaml", good)

	cfg := &config.Config{PluginsConfDir: confDir}
	mgr, err := NewPluginManager(cfg, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	if mgr.Plugins["bad"] != nil {
		t.Errorf("invalid plugin should not be loaded")
	}
	if mgr.Plugins["good"] == nil {
		t.Errorf("valid plugin should still be loaded after invalid one")
	}
}

func TestNewPluginManager_DuplicatePluginReturnsError(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	exec := filepath.Join(execDir, "demo.sh")
	if err := os.WriteFile(exec, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write exec: %v", err)
	}

	yaml := `name: demo
cron: "*/5 * * * *"
exec_path: ` + exec + `
enable: true
`
	writePluginYAML(t, confDir, "a.yaml", yaml)
	writePluginYAML(t, confDir, "b.yaml", yaml)

	cfg := &config.Config{PluginsConfDir: confDir}
	if _, err := NewPluginManager(cfg, newTestLogger()); err == nil {
		t.Fatalf("expected duplicate plugin error, got nil")
	}
}

func TestNewPluginManager_MissingConfDir(t *testing.T) {
	cfg := &config.Config{PluginsConfDir: filepath.Join(t.TempDir(), "no-such-dir")}
	if _, err := NewPluginManager(cfg, newTestLogger()); err == nil {
		t.Fatalf("expected error for missing dir")
	}
}

func TestNewPluginManager_IgnoresSubdir(t *testing.T) {
	// 子目录应被跳过而不会引发错误（file.IsDir 分支）。
	confDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(confDir, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	cfg := &config.Config{PluginsConfDir: confDir}
	mgr, err := NewPluginManager(cfg, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	if got := len(mgr.Plugins); got != 0 {
		t.Errorf("expected no plugins, got %d", got)
	}
}

func TestRunningPlugin_IsTimeout(t *testing.T) {
	cases := []struct {
		name      string
		timeout   int
		startedAt time.Time
		want      bool
	}{
		{"resident never times out", -1, time.Now().Add(-24 * time.Hour), false},
		{"within timeout", 60, time.Now(), false},
		{"already timed out", 1, time.Now().Add(-2 * time.Second), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rp := &RunningPlugin{
				Plugin:    &Plugin{Name: "demo", Timeout: c.timeout},
				StartTime: c.startedAt,
			}
			if got := rp.IsTimeout(); got != c.want {
				t.Errorf("IsTimeout = %v, want %v", got, c.want)
			}
		})
	}
}

func TestRunningPlugin_IsExited(t *testing.T) {
	t.Run("not exited", func(t *testing.T) {
		rp := &RunningPlugin{doneCh: make(chan error)}
		if rp.IsExited() {
			t.Errorf("IsExited should be false before doneCh closed")
		}
	})
	t.Run("exited after channel closed", func(t *testing.T) {
		ch := make(chan error)
		close(ch)
		rp := &RunningPlugin{doneCh: ch}
		if !rp.IsExited() {
			t.Errorf("IsExited should be true after doneCh closed")
		}
	})
	t.Run("exited after value sent", func(t *testing.T) {
		ch := make(chan error, 1)
		ch <- nil
		rp := &RunningPlugin{doneCh: ch}
		if !rp.IsExited() {
			t.Errorf("IsExited should be true when doneCh has pending value")
		}
	})
}

func TestRunningPlugin_GetAbsPath(t *testing.T) {
	t.Run("cached value returned directly", func(t *testing.T) {
		rp := &RunningPlugin{AbsPath: "/already/abs", Plugin: &Plugin{ExecPath: "ignored"}}
		if got := rp.GetAbsPath(); got != "/already/abs" {
			t.Errorf("got %q, want cached value", got)
		}
	})

	t.Run("computes absolute path and caches", func(t *testing.T) {
		dir := t.TempDir()
		exec := filepath.Join(dir, "demo.sh")
		if err := os.WriteFile(exec, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatalf("write: %v", err)
		}
		rp := &RunningPlugin{Plugin: &Plugin{ExecPath: exec}}
		got := rp.GetAbsPath()
		if !filepath.IsAbs(got) {
			t.Errorf("expected abs path, got %q", got)
		}
		if rp.AbsPath != got {
			t.Errorf("AbsPath should be cached, AbsPath=%q got=%q", rp.AbsPath, got)
		}
		// 二次调用直接读取缓存
		if again := rp.GetAbsPath(); again != got {
			t.Errorf("second call returned %q, want cached %q", again, got)
		}
	})
}

// startScriptPlugin 以 RunPlugin 相同的方式（独立进程组）启动一个脚本进程，
// 并构造对应的 RunningPlugin；脚本阻塞在 read 上，等待 Stop 回收。
func startScriptPlugin(t *testing.T, name, shebang string) *RunningPlugin {
	t.Helper()
	// 识别脚本插件依赖 /proc/<pid>/exe 与 /proc/<pid>/fd，仅 Linux 可用
	if runtime.GOOS != "linux" {
		t.Skip("script plugin stop detection requires /proc")
	}
	// /proc/<pid>/fd 给出的是解析过符号链接的路径，这里先把临时目录解析一遍，
	// 保证与 GetAbsPath 的结果可比。
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("resolve temp dir: %v", err)
	}
	// 脚本只阻塞在内建命令 read 上，不派生子进程：cmd.Wait 只等解释器退出，
	// 如果脚本里还有 sleep 之类的子进程，它被 SIGKILL 后要等 1 号进程回收，
	// 断言进程组消失时就会偶发失败。
	script := filepath.Join(dir, name+".sh")
	if err := os.WriteFile(script, []byte(shebang+"\nread line\n"), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}
	// 标准输入接到一个既没有数据、也不会关闭的管道，让 read 一直阻塞
	stdin, stdinWriter, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stdin pipe: %v", err)
	}
	t.Cleanup(func() { _ = stdin.Close(); _ = stdinWriter.Close() })
	cmd := exec.Command(script)
	cmd.Stdin = stdin
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", script, err)
	}
	rp := &RunningPlugin{
		Plugin:    &Plugin{Name: name, ExecPath: script},
		Pid:       cmd.Process.Pid,
		StartTime: time.Now(),
		Cmd:       cmd,
		doneCh:    make(chan error),
		log:       logx.Nop(),
	}
	go func() {
		rp.doneCh <- rp.Cmd.Wait()
		close(rp.doneCh)
	}()
	t.Cleanup(func() { _ = syscall.Kill(-rp.Pid, syscall.SIGKILL) })
	// 等解释器打开脚本文件，而不是固定睡眠：机器负载高时解释器启动可能较慢
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := rp.readScriptPath(); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("interpreter of %s did not open the script within 5s", script)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return rp
}

// processGroupAlive 报告进程组是否还有成员。
func processGroupAlive(pgid int) bool {
	return syscall.Kill(-pgid, 0) == nil
}

func TestRunningPlugin_Stop_KillsScriptPlugins(t *testing.T) {
	cases := []struct {
		name        string
		interpreter string // 解释器的可执行文件名；系统上没有时跳过该用例
	}{
		// bash 把脚本保存在 fd 255
		{"bash 脚本", "bash"},
		// RHEL 系的 sh 就是 bash；Debian 系的 sh 是 dash；Alpine 的 sh 是 busybox，
		// 后两者把脚本保存在 fd 10
		{"sh 脚本", "sh"},
		{"dash 脚本", "dash"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			interpreter, err := exec.LookPath(c.interpreter)
			if err != nil {
				t.Skipf("%s is not installed on this system", c.interpreter)
			}
			rp := startScriptPlugin(t, "stopme", "#!"+interpreter)
			if !processGroupAlive(rp.Pid) {
				t.Fatalf("plugin process group %d should be running before Stop", rp.Pid)
			}

			if err := rp.Stop(); err != nil {
				t.Fatalf("Stop() error = %v", err)
			}
			if processGroupAlive(rp.Pid) {
				t.Fatalf("plugin process group %d is still alive after Stop", rp.Pid)
			}
			// Stop 已经取走了退出结果；这里等通道关闭，确认回收协程也已结束
			select {
			case <-rp.doneCh:
			case <-time.After(3 * time.Second):
				t.Fatalf("doneCh should be closed after Stop")
			}
		})
	}
}

// TestManagerSchedulerFires 是调度循环的端到端冒烟：@every 快周期插件
// 由 runScheduleLoop 触发拉起，Snapshot 能观察到执行记录，Stop 收敛退出。
func TestManagerSchedulerFires(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	execPath := filepath.Join(execDir, "demo.sh")
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write exec: %v", err)
	}
	yamlContent := `name: demo
cron: "@every 100ms"
exec_path: ` + execPath + `
timeout: 30
enable: true
run_on_boot: false
`
	writePluginYAML(t, confDir, "demo.yaml", yamlContent)
	mgr, err := NewPluginManager(&config.Config{PluginsConfDir: confDir}, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	mgr.Start()
	defer mgr.Stop()

	deadline := time.Now().Add(3 * time.Second)
	for {
		snapshot := mgr.Snapshot()
		if len(snapshot) == 1 && snapshot[0].LastRunAt != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("scheduled fire not observed, snapshot = %+v", snapshot)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestNewPluginManager_LegacySixFieldCron 验证旧 6 段（带秒）存量表达式的
// 兼容迁移：常量秒（含 R() 展开随机秒）折算为固定运行时抖动、语义等价；
// 非常量秒位（*/30 等）剥位降级为分钟粒度；Quartz 的 ? 按 * 处理。
func TestNewPluginManager_LegacySixFieldCron(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	execPath := filepath.Join(execDir, "demo.sh")
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write exec: %v", err)
	}

	write := func(name, cron string) *Plugin {
		t.Helper()
		yamlContent := `name: ` + name + `
cron: "` + cron + `"
exec_path: ` + execPath + `
enable: true
`
		writePluginYAML(t, confDir, name+".yaml", yamlContent)
		return nil
	}

	write("const-sec", "23 41 14 * * ?")               // 旧 sysinfo 风格展开后的形态
	write("step-sec", "*/30 * * * * *")                // 显式秒级周期 → 降级
	write("rand-sec", "R(0-59) R(0-59) R(0-23) * * ?") // 旧 sysinfo 原始形态

	mgr, err := NewPluginManager(&config.Config{PluginsConfDir: confDir}, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}

	p := mgr.AllPlugins["const-sec"]
	if p == nil {
		t.Fatalf("const-sec plugin missing")
	}
	if p.Cron != "41 14 * * *" {
		t.Errorf("const-sec normalized cron = %q, want %q", p.Cron, "41 14 * * *")
	}
	if p.jitter != 23*time.Second {
		t.Errorf("const-sec jitter = %v, want 23s", p.jitter)
	}

	p = mgr.AllPlugins["step-sec"]
	if p == nil {
		t.Fatalf("step-sec plugin missing")
	}
	if p.Cron != "* * * * *" {
		t.Errorf("step-sec normalized cron = %q, want %q (minute granularity)", p.Cron, "* * * * *")
	}
	if p.jitter != 0 {
		t.Errorf("step-sec jitter = %v, want 0 (degraded)", p.jitter)
	}

	p = mgr.AllPlugins["rand-sec"]
	if p == nil {
		t.Fatalf("rand-sec plugin missing")
	}
	fields := strings.Fields(p.Cron)
	if len(fields) != 5 {
		t.Fatalf("rand-sec cron fields = %v, want 5", fields)
	}
	sec, err := strconv.Atoi(fields[0]) // 展开后的随机分
	if err != nil {
		t.Fatalf("rand-sec first field not int: %q", fields[0])
	}
	if sec < 0 || sec > 59 {
		t.Errorf("rand-sec minute = %d, out of [0,59]", sec)
	}
	// R(0-59) 展开出的秒位**可以合法地是 0**（随机到 0 秒），此时抖动为 0：
	// 断言写成 (0, 1m) 会让这条用例有 1/60 的概率随机失败（CI 上已实际发生）。
	if p.jitter < 0 || p.jitter >= time.Minute {
		t.Errorf("rand-sec jitter = %v, want within [0, 1m)", p.jitter)
	}
}

func TestManagerPluginControl(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	execPath := filepath.Join(execDir, "demo.sh")
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write exec: %v", err)
	}
	yamlContent := `name: demo
version: v1.0.0
description: demo plugin
cron: "*/5 * * * *"
exec_path: ` + execPath + `
timeout: 30
enable: true
run_on_boot: false
`
	writePluginYAML(t, confDir, "demo.yaml", yamlContent)
	mgr, err := NewPluginManager(&config.Config{PluginsConfDir: confDir}, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	snapshot := mgr.Snapshot()
	if len(snapshot) != 1 || !snapshot[0].Enabled || snapshot[0].Status != "idle" ||
		snapshot[0].Description != "demo plugin" {
		t.Fatalf("snapshot = %+v", snapshot)
	}

	if err := mgr.SetEnabled("demo", false); err != nil {
		t.Fatalf("disable: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(confDir, "demo.yaml"))
	if err != nil || !strings.Contains(string(data), "enable: false") {
		t.Fatalf("yaml after disable = %q err %v", data, err)
	}
	if len(mgr.Plugins) != 0 || mgr.Snapshot()[0].Status != "disabled" {
		t.Fatalf("plugin still enabled: %+v", mgr.Snapshot())
	}
	if err := mgr.SetEnabled("demo", true); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if len(mgr.Plugins) != 1 || !mgr.Snapshot()[0].Enabled {
		t.Fatalf("plugin not re-enabled: %+v", mgr.Snapshot())
	}

	if err := mgr.RunNow("demo"); err != nil {
		t.Fatalf("run now: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		snapshot = mgr.Snapshot()
		if snapshot[0].LastExitCode != nil {
			if *snapshot[0].LastExitCode != 0 {
				t.Fatalf("plugin exit code = %d", *snapshot[0].LastExitCode)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("plugin exit not recorded")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := mgr.StopNow("demo"); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if err := mgr.SetEnabled("missing", true); err == nil {
		t.Fatal("enabled missing plugin")
	}
}

// writeMarkerPlugin 写入一个向 marker 文件追加一行 "ran" 后正常退出的脚本，
// 用于断言插件是否被实际拉起（不依赖 /proc，macOS 与 Linux 均可运行）。
func writeMarkerPlugin(t *testing.T, dir, name, marker string) string {
	t.Helper()
	script := filepath.Join(dir, name+".sh")
	content := "#!/bin/sh\necho ran >> " + strconv.Quote(marker) + "\nexit 0\n"
	if err := os.WriteFile(script, []byte(content), 0o755); err != nil {
		t.Fatalf("write marker plugin: %v", err)
	}
	return script
}

func countMarkerLines(t *testing.T, marker string) int {
	t.Helper()
	data, err := os.ReadFile(marker)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return 0
	}
	return len(strings.Split(s, "\n"))
}

func waitMarkerLines(t *testing.T, marker string, want int) {
	t.Helper()
	// 10s 截止（原 3s）：marker 由 /bin/sh 子进程写出，高负载机器（CI 并行、
	// 同机 cargo/go 多套测试同时跑）下进程启动可能超过 3s 造成偶发红。
	deadline := time.Now().Add(10 * time.Second)
	for {
		if got := countMarkerLines(t, marker); got >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("marker %s lines = %d, want >= %d", marker, countMarkerLines(t, marker), want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestNewPluginManager_EnableRunOnBootMatrix 覆盖 enable × run_on_boot 四种组合：
// enable=false 时既不执行 run_on_boot，也不响应高频 cron；enable=true 时行为保持不变。
//
// ⚠️ 时序口径：cron 的 @every 亚秒 interval 会被钳到 1s 且 Next 按整秒界对齐
// （oekit/pkg/timex/cron.Every）。因此「enabled + 无 run_on_boot」必须配长
// 周期 cron（@every 1h）才与「启动即跑」正交；「disabled + 高频 cron」的
// 观察窗必须跨过至少一个整秒界，否则「未触发」可能只是还没到点。
func TestNewPluginManager_EnableRunOnBootMatrix(t *testing.T) {
	cases := []struct {
		name      string
		enable    bool
		runOnBoot bool
		wantRun   bool
		cron      string
	}{
		{"enabled with run_on_boot", true, true, true, "@every 1h"},
		{"enabled without run_on_boot", true, false, false, "@every 1h"},
		{"disabled with run_on_boot", false, true, false, "@every 100ms"},
		{"disabled without run_on_boot", false, false, false, "@every 100ms"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			confDir := t.TempDir()
			execDir := t.TempDir()
			marker := filepath.Join(execDir, "marker.log")
			execPath := writeMarkerPlugin(t, execDir, "demo", marker)

			yamlContent := "name: demo\n" +
				"cron: \"" + tc.cron + "\"\n" +
				"exec_path: " + execPath + "\n" +
				"timeout: 30\n" +
				"enable: " + strconv.FormatBool(tc.enable) + "\n" +
				"run_on_boot: " + strconv.FormatBool(tc.runOnBoot) + "\n"
			writePluginYAML(t, confDir, "demo.yaml", yamlContent)

			mgr, err := NewPluginManager(&config.Config{PluginsConfDir: confDir}, newTestLogger())
			if err != nil {
				t.Fatalf("NewPluginManager: %v", err)
			}
			mgr.Start()
			if tc.wantRun {
				waitMarkerLines(t, marker, 1)
			} else if !tc.enable {
				// 跨过下一个整秒界 + 缓冲：@every 100ms 被钳到 1s 且整秒对齐，
				// 窗口内必跨过一个理论触发点，误注册的 cron 会在此暴露。
				now := time.Now()
				time.Sleep(time.Until(now.Truncate(time.Second).Add(time.Second)) + 150*time.Millisecond)
			} else {
				// 长周期 cron（1h）下 300ms 内必无 cron 触发，只验证未被启动即拉起。
				time.Sleep(300 * time.Millisecond)
			}
			mgr.Stop()

			if got := countMarkerLines(t, marker); (got > 0) != tc.wantRun {
				t.Fatalf("executions = %d, wantRun = %v", got, tc.wantRun)
			}
			if mgr.AllPlugins["demo"] == nil {
				t.Fatal("plugin should be registered in AllPlugins")
			}
			snap := mgr.Snapshot()
			if len(snap) != 1 || snap[0].Enabled != tc.enable {
				t.Fatalf("snapshot = %+v", snap)
			}
			if !tc.enable && snap[0].Status != "disabled" {
				t.Fatalf("disabled plugin status = %q, want disabled", snap[0].Status)
			}
		})
	}
}

// TestManagerDisablePersistsAcrossReloadWithRunOnBoot 复现控制台禁用后重启 agent 的场景：
// SetEnabled(false) 回写配置后重新加载，run_on_boot=true 不得让插件复活。
func TestManagerDisablePersistsAcrossReloadWithRunOnBoot(t *testing.T) {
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
	cfg := &config.Config{PluginsConfDir: confDir}

	mgr1, err := NewPluginManager(cfg, newTestLogger())
	if err != nil {
		t.Fatalf("first NewPluginManager: %v", err)
	}
	mgr1.Start()
	defer mgr1.Stop()
	waitMarkerLines(t, marker, 1)
	mgr1.CleanupRunningPlugins()

	if err := mgr1.SetEnabled("demo", false); err != nil {
		t.Fatalf("SetEnabled(false): %v", err)
	}

	mgr2, err := NewPluginManager(cfg, newTestLogger())
	if err != nil {
		t.Fatalf("second NewPluginManager: %v", err)
	}
	mgr2.Start()
	defer mgr2.Stop()
	time.Sleep(200 * time.Millisecond)
	if got := countMarkerLines(t, marker); got != 1 {
		t.Fatalf("marker lines after reload = %d, want 1 (disabled plugin must not auto-start)", got)
	}
	if snap := mgr2.Snapshot(); len(snap) != 1 || snap[0].Status != "disabled" {
		t.Fatalf("snapshot after reload = %+v", snap)
	}
}

// TestManagerRunNowAllowedWhenDisabled 锁定边界：禁用仅关闭自动启动，
// 运维人员显式调用 RunNow 执行一次性任务仍然允许。
func TestManagerRunNowAllowedWhenDisabled(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	marker := filepath.Join(execDir, "marker.log")
	execPath := writeMarkerPlugin(t, execDir, "demo", marker)

	yamlContent := "name: demo\n" +
		"cron: \"*/5 * * * *\"\n" +
		"exec_path: " + execPath + "\n" +
		"timeout: 30\n" +
		"enable: false\n" +
		"run_on_boot: false\n"
	writePluginYAML(t, confDir, "demo.yaml", yamlContent)
	mgr, err := NewPluginManager(&config.Config{PluginsConfDir: confDir}, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	if err := mgr.RunNow("demo"); err != nil {
		t.Fatalf("RunNow on disabled plugin: %v", err)
	}
	waitMarkerLines(t, marker, 1)
}

func TestRunningPlugin_Stop_SkipsOtherScriptProcess(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skipf("sh is not installed on this system")
	}
	rp := startScriptPlugin(t, "other", "#!"+sh)
	// 进程的实际脚本与插件声明的路径不一致：不能误杀
	rp.Plugin.ExecPath = rp.Plugin.ExecPath + ".declared"

	// #24：脚本路径对不上时不能静默返回成功——调用方（SetEnabled / StopNow /
	// runScheduled）会把 nil 当成「已停止」，进而继续拉起新实例。
	if err := rp.Stop(); err == nil {
		t.Fatal("Stop() 应返回错误：脚本路径不匹配，不能谎报已停止")
	}
	if !processGroupAlive(rp.Pid) {
		t.Fatalf("plugin process group %d was killed although it is not the target", rp.Pid)
	}
}

// TestManagerManifestEnvExpansionAndStrictPaths 是 ma#143 的验收面：
// 1. 清单 ${VAR} 展开（统一 oekit config 解码后生效）；
// 2. ${VAR} 未设置时展开为空 → 不可执行路径走既有降级行为（装载不 panic）；
// 3. SetEnabled 翻转后回写产物仍可被统一解码器解析（persistEnabled 写前校验）。
func TestManagerManifestEnvExpansionAndStrictPaths(t *testing.T) {
	confDir := t.TempDir()
	execDir := t.TempDir()
	marker := filepath.Join(execDir, "marker.log")
	execPath := writeMarkerPlugin(t, execDir, "demo", marker)

	t.Setenv("MA143_EXEC", execPath)
	yamlContent := "name: demo\n" +
		"cron: \"@every 1h\"\n" +
		"exec_path: ${MA143_EXEC}\n" +
		"timeout: 30\n" +
		"enable: true\n" +
		"run_on_boot: true\n"
	writePluginYAML(t, confDir, "demo.yaml", yamlContent)
	cfg := &config.Config{PluginsConfDir: confDir}

	mgr, err := NewPluginManager(cfg, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager: %v", err)
	}
	mgr.Start()
	defer mgr.Stop()
	waitMarkerLines(t, marker, 1) // ${VAR} 展开成功 → cron 跑起来写了 marker
	mgr.CleanupRunningPlugins()

	// SetEnabled 翻转 → persistEnabled 回写 → 产物经 oekit 校验后再落盘。
	if err := mgr.SetEnabled("demo", false); err != nil {
		t.Fatalf("SetEnabled(false): %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(confDir, "demo.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var check Plugin
	if err := ekitconfig.Unmarshal(raw, &check); err != nil {
		t.Fatalf("persisted manifest must decode via oekit: %v", err)
	}
	if check.Enable {
		t.Error("persisted enable should be false")
	}

	// 坏清单：统一解码器报错 → 启动扫描跳过该插件（既有降级行为，不 panic）。
	writePluginYAML(t, confDir, "broken.yaml", "name: broken\nexec_path: [\n")
	mgr2, err := NewPluginManager(cfg, newTestLogger())
	if err != nil {
		t.Fatalf("NewPluginManager with broken manifest: %v", err)
	}
	mgr2.Start()
	defer mgr2.Stop()
	for _, s := range mgr2.Snapshot() {
		if s.Name == "broken" {
			t.Error("broken manifest must be skipped")
		}
	}
}
