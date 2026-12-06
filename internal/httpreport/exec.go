package httpreport

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const (
	defaultCommandTimeout = 120 * time.Second
	maxCommandTimeout     = 900 * time.Second
	defaultMaxOutput      = 256 << 10
	killGrace             = 5 * time.Second
)

// CommandExecution 是一次命令执行的观测结果。
type CommandExecution struct {
	Status     string
	ExitCode   int
	Output     string
	Error      string
	StartedAt  int64
	FinishedAt int64
}

// ExecuteCommand 在 workDir 下用 bash（无 bash 时退回 sh）执行命令。
// 超时或 ctx 取消时先 SIGTERM 整个进程组，宽限期后 SIGKILL。
func ExecuteCommand(ctx context.Context, workDir, commandLine string, timeout time.Duration,
	maxOutput int64,
) CommandExecution {
	if timeout <= 0 {
		timeout = defaultCommandTimeout
	}
	if timeout > maxCommandTimeout {
		timeout = maxCommandTimeout
	}
	if maxOutput <= 0 {
		maxOutput = defaultMaxOutput
	}
	started := time.Now()
	result := CommandExecution{StartedAt: started.Unix()}

	output := &limitedBuffer{limit: maxOutput}
	cmd := exec.Command(shellPath(), "-c", commandLine)
	if workDir != "" {
		cmd.Dir = workDir
	}
	cmd.Env = os.Environ()
	cmd.Stdout = output
	cmd.Stderr = output
	// 独立进程组：超时可以一次清理整棵进程树。
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		result.Status = "failed"
		result.ExitCode = 127
		result.Output = output.String()
		result.Error = "start command: " + err.Error()
		result.FinishedAt = time.Now().Unix()
		return result
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	exitCode := -1
	select {
	case err := <-done:
		exitCode = extractExitCode(cmd, err)
	case <-timer.C:
		signalGroup(cmd, syscall.SIGTERM)
		exitCode = waitAfterSignal(done, cmd)
		result.Status = "timeout"
		result.Error = fmt.Sprintf("execution timed out after %s", timeout)
	case <-ctx.Done():
		signalGroup(cmd, syscall.SIGTERM)
		exitCode = waitAfterSignal(done, cmd)
		result.Status = "failed"
		result.Error = "execution canceled"
	}

	result.ExitCode = exitCode
	result.Output = output.String()
	if output.truncated {
		result.Output += "\n...[output truncated]"
	}
	result.FinishedAt = time.Now().Unix()
	if result.Status == "" {
		if exitCode == 0 {
			result.Status = "success"
		} else {
			result.Status = "failed"
			result.Error = fmt.Sprintf("command exited with code %d", exitCode)
		}
	}
	return result
}

// shellPath 优先 bash：控制面命令模板可能使用 [[ ]]、pipefail 等 bash 语法。
func shellPath() string {
	if _, err := exec.LookPath("bash"); err == nil {
		return "bash"
	}
	return "sh"
}

func signalGroup(cmd *exec.Cmd, signal syscall.Signal) {
	if cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, signal)
}

// waitAfterSignal 等待进程退出；宽限期后强杀整个进程组。
func waitAfterSignal(done <-chan error, cmd *exec.Cmd) int {
	select {
	case err := <-done:
		return extractExitCode(cmd, err)
	case <-time.After(killGrace):
		signalGroup(cmd, syscall.SIGKILL)
		return extractExitCode(cmd, <-done)
	}
}

func extractExitCode(cmd *exec.Cmd, err error) int {
	if err == nil {
		if cmd.ProcessState != nil {
			return cmd.ProcessState.ExitCode()
		}
		return 0
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		return exitErr.ExitCode()
	}
	return -1
}

// limitedBuffer 只保留前 limit 字节，避免大输出撑爆内存与回传体积。
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int64
	truncated bool
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	if w.limit <= 0 {
		w.buf.Write(p)
		return len(p), nil
	}
	remaining := w.limit - int64(w.buf.Len())
	if remaining > 0 {
		if int64(len(p)) <= remaining {
			w.buf.Write(p)
		} else {
			w.buf.Write(p[:remaining])
			w.truncated = true
		}
	} else {
		w.truncated = true
	}
	return len(p), nil
}

func (w *limitedBuffer) String() string {
	return w.buf.String()
}
