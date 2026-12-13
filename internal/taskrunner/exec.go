package taskrunner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// defaultExecTimeout 是 RunArtifactAction.TimeoutS <= 0 时的回退值。
// 与 design.md D5 "execution timeout default 300s" 一致。
const defaultExecTimeout = 300 * time.Second

// execRequestedTimeout 返回本任务实际会使用的执行超时（含默认值回退），
// 供节点本地策略在执行前裁决。
func execRequestedTimeout(timeoutS int32) time.Duration {
	if timeoutS <= 0 {
		return defaultExecTimeout
	}
	return time.Duration(timeoutS) * time.Second
}

// sigTermGrace 是收到 timeout / cancel 后 SIGTERM 到 SIGKILL 之间的
// 宽限时间。spec.md 固定为 5s。
const sigTermGrace = 5 * time.Second

// execResult 汇总 exec 阶段的可观测结果。runner.go 会把它翻译成 Report。
type execResult struct {
	// ExitCode 来自进程退出状态；被 kill 时取 -1；未启动时取 127。
	ExitCode int32
	// Output 是合并的 stdout+stderr；超过 OutputInlineLimit 时保留全量
	// 并由 runner 决定是上传 CAS 还是截断。
	Output []byte
	// TimedOut 为 true 时意味着进程因 Timeout 被 kill。
	TimedOut bool
	// Canceled 为 true 时意味着被 runCtx 外部取消。
	Canceled bool
	// StartedAt / EndedAt 以 Unix 秒为精度；runner 组装 Report 时使用。
	StartedAt int64
	EndedAt   int64
}

// scriptInterpreter 返回执行 run.sh 的解释器。
// 控制面下发的运维脚本普遍按 bash 语法编写（[[ ]]、数组、set -o pipefail 等），
// 而 Ubuntu / Debian 上 /bin/sh 是 dash，用 sh 执行会直接语法报错；
// 因此优先用 bash，仅在系统没有 bash 时才退回 sh。
func scriptInterpreter() string {
	if _, err := exec.LookPath("bash"); err == nil {
		return "bash"
	}
	return "sh"
}

// runShell 在 workDir 下执行 `<bash|sh> run.sh $ARGS_B64`（见 scriptInterpreter），
// 其中 $1 = ArgsB64 字段的原值（不解码、不切分）。run.sh 内部按需自行 `base64 -d`。
// 返回的 execResult.ExitCode / Output 必填；err 仅在 fork/exec 阶段失败
// （非 "run.sh not exit zero"）时返回。
//
// 透传语义：与业务 run.sh 的"$1 是完整 base64 字符串"约定一致。
// args_b64 为空串时不传任何位置参数。
//
// 超时与取消语义（与 spec.md "exec step invocation and capture" 和
// "cancel behavior" 对齐）：
//   - timeout 抵达后先发 SIGTERM，等待 sigTermGrace；仍未退出则 SIGKILL。
//   - ctx 被取消等效于 timeout，但最终 report status=CANCELED 而非 TIMEOUT
//     （由 runner 根据返回值分支）。
func runShell(ctx context.Context, workDir, argsB64 string, timeout time.Duration) (*execResult, error) {
	if timeout <= 0 {
		timeout = defaultExecTimeout
	}
	scriptPath := filepath.Join(workDir, "run.sh")
	if _, err := os.Stat(scriptPath); err != nil {
		// 快速失败路径：spec.md "missing run.sh" scenario。
		if errors.Is(err, os.ErrNotExist) {
			return &execResult{
				ExitCode:  127,
				Output:    []byte("run.sh not found"),
				StartedAt: nowUnix(),
				EndedAt:   nowUnix(),
			}, nil
		}
		return nil, fmt.Errorf("stat run.sh: %w", err)
	}

	// 构造命令：把 argsB64 原值作为 $1 透传给 run.sh，由脚本自行解码。
	// 空串时不附带位置参数，让 run.sh 自己处理"无参数"分支。
	cmdArgs := []string{"run.sh"}
	if argsB64 != "" {
		cmdArgs = append(cmdArgs, argsB64)
	}
	cmd := exec.Command(scriptInterpreter(), cmdArgs...)
	cmd.Dir = workDir
	// stdout/stderr 合并到同一 buffer；run.sh 内部的诊断也能被抓到。
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	// 给 cmd 一个独立的 process group，便于超时时一次性 kill 整棵进程树。
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	res := &execResult{StartedAt: nowUnix()}
	if err := cmd.Start(); err != nil {
		// 启动失败（二进制不存在、权限不足、资源耗尽等）；按 spec
		// 归入 E_EXEC_NONZERO，exit_code 仍填 127。
		res.ExitCode = 127
		res.Output = []byte("exec start failed: " + err.Error())
		res.EndedAt = nowUnix()
		return res, nil
	}

	// 用两个通道合并三种终止路径：正常结束 / timeout / ctx 取消。
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case err := <-done:
		res.ExitCode = int32(extractExitCode(cmd, err))
	case <-timer.C:
		res.TimedOut = true
		killProcessGroup(cmd)
		waitWithGrace(done, &res.ExitCode)
	case <-ctx.Done():
		res.Canceled = true
		killProcessGroup(cmd)
		waitWithGrace(done, &res.ExitCode)
	}
	res.EndedAt = nowUnix()
	res.Output = buf.Bytes()
	return res, nil
}

// extractExitCode 从 cmd.Wait() 返回的 err 里提取真实退出码。正常退出
// 时 err==nil 且 cmd.ProcessState.ExitCode() 有效；非零退出时 err 是
// *exec.ExitError，依然可取 ExitCode；其他 err（IO 错等）退回 -1。
func extractExitCode(cmd *exec.Cmd, err error) int {
	if err == nil {
		return cmd.ProcessState.ExitCode()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

// killProcessGroup 向 cmd 的进程组发 SIGTERM；若在 sigTermGrace 内仍未
// 自行退出则补一枪 SIGKILL。调用方应在调用后再从 done 通道读一次 Wait
// 以避免泄漏。
func killProcessGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	// 使用 -pid 语义：面向整个进程组。Setpgid=true 时 pgid == pid。
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	// 异步 5s 后补 SIGKILL；如果进程已退出这次 Kill 会直接返回 ESRCH，
	// 忽略即可。
	time.AfterFunc(sigTermGrace, func() {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	})
}

// waitWithGrace 从 done 通道读出 cmd.Wait() 的结果，最多等待 2*sigTermGrace。
// 用于超时/取消路径：即便 SIGKILL 也可能因 defunct 卡住短暂时间。
func waitWithGrace(done <-chan error, exitCode *int32) {
	select {
	case err := <-done:
		if err != nil {
			*exitCode = -1
		} else {
			*exitCode = 0
		}
	case <-time.After(2 * sigTermGrace):
		*exitCode = -1 // wait 自身超时；标成 -1 提示上层
	}
}
