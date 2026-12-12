package plugin

import (
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/oekit/logx"
)

// startLongLivedProcess 拉起一个长时间存活的子进程（独立进程组），
// 用来构造「进程还活着，但 Stop() 无法确认身份」的场景。
// 与 startScriptPlugin 不同，它不依赖 /proc，因此可以在任何平台运行。
func startLongLivedProcess(t *testing.T, name string) *RunningPlugin {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start sleep process: %v", err)
	}
	rp := &RunningPlugin{
		Plugin:    &Plugin{Name: name, ExecPath: cmd.Path},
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
	t.Cleanup(func() {
		// 兜底回收，避免测试泄漏进程
		_ = syscall.Kill(-rp.Pid, syscall.SIGKILL)
	})
	return rp
}

// TestRunningPlugin_Stop_AliveButProcUnavailable_ReturnsError 覆盖 #24 的第一条路径：
// 进程仍在运行，但 /proc 读不到身份信息 —— 必须返回错误，不能谎报「已停止」。
func TestRunningPlugin_Stop_AliveButProcUnavailable_ReturnsError(t *testing.T) {
	rp := startLongLivedProcess(t, "proc-missing")
	orig := procRoot
	procRoot = t.TempDir() // 指向空目录，模拟 /proc 不可用
	t.Cleanup(func() { procRoot = orig })

	err := rp.Stop()
	if err == nil {
		t.Fatal("Stop() 应返回错误：进程还活着却无法确认身份，不能谎报已停止")
	}
	if !strings.Contains(err.Error(), "cannot verify process identity") {
		t.Fatalf("错误信息应说明身份无法确认，实际：%v", err)
	}
	if !processGroupAlive(rp.Pid) {
		t.Fatal("身份无法确认时不应杀进程")
	}
}

// TestRunningPlugin_Stop_AliveButScriptPathMismatch_ReturnsError 覆盖 #24 的第二条路径：
// 进程仍在运行，但解释器持有的脚本路径与插件声明不一致 —— 必须返回错误，且不误杀。
func TestRunningPlugin_Stop_AliveButScriptPathMismatch_ReturnsError(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skipf("sh is not installed on this system")
	}
	rp := startScriptPlugin(t, "other", "#!"+sh)
	rp.Plugin.ExecPath = rp.Plugin.ExecPath + ".declared" // 身份对不上

	err = rp.Stop()
	if err == nil {
		t.Fatal("Stop() 应返回错误：脚本路径不匹配，不能谎报已停止")
	}
	if !strings.Contains(err.Error(), "cannot verify process identity") {
		t.Fatalf("错误信息应说明身份无法确认，实际：%v", err)
	}
	if !processGroupAlive(rp.Pid) {
		t.Fatal("身份无法确认时不应杀进程")
	}
}

// TestRunningPlugin_Stop_AlreadyExited_ReturnsNil 确认「进程确实已退出」时仍返回 nil，
// 修复不能把正常路径一起改坏。
func TestRunningPlugin_Stop_AlreadyExited_ReturnsNil(t *testing.T) {
	rp := startLongLivedProcess(t, "exited")
	if err := syscall.Kill(-rp.Pid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill: %v", err)
	}
	select {
	case <-rp.doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("插件进程未在预期时间内退出")
	}

	if err := rp.Stop(); err != nil {
		t.Fatalf("进程已退出时 Stop() 应返回 nil，实际：%v", err)
	}
}

// TestManager_StopNowKeepsInstanceWhenStopFails 确认停止失败时：
//   - 错误如实返回给调用方（不谎报「已停止」）；
//   - 实例仍留在运行表里，后续可重试、退出时也能回收。
func TestManager_StopNowKeepsInstanceWhenStopFails(t *testing.T) {
	rp := startLongLivedProcess(t, "keep")
	orig := procRoot
	procRoot = t.TempDir()
	t.Cleanup(func() { procRoot = orig })

	mgr := &Manager{
		Plugins:        map[string]*Plugin{},
		AllPlugins:     map[string]*Plugin{},
		RunningPlugins: map[string]*RunningPlugin{rp.Plugin.Name: rp},
		log:            newTestLogger(),
	}
	if err := mgr.StopNow(rp.Plugin.Name); err == nil {
		t.Fatal("StopNow 应返回错误：停止失败不能上报成功")
	}
	mgr.Lock.Lock()
	_, still := mgr.RunningPlugins[rp.Plugin.Name]
	mgr.Lock.Unlock()
	if !still {
		t.Fatal("停止失败后实例应保留在运行表里，等待重试")
	}
}
