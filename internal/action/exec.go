package action

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/oekit/logx"
	"github.com/oekit/pkg/stringx"

	"github.com/tuxbuddy/manage-agent/internal/policy"
	"github.com/tuxbuddy/manage-agent/internal/upgrade"
)

// ExecCmdAction 是 task-manager 的 exec_cmd 载荷。
type ExecCmdAction struct {
	Command  string `json:"cmd"`
	TimeoutS int32  `json:"timeout_s,omitempty"`
}

// ExecExecutor 在 agent 上执行 shell 命令，并把结果通过 Reporter 回传。
// 这是旧 TCP 通道补齐 package_install / 通用排障命令的入口。
// 执行前先过节点本地策略（manage-agent#29），拒绝时以
// reason=denied_by_local_policy 回执。
type ExecExecutor struct {
	reporter upgrade.Reporter
	policy   *policy.Engine
	log      logx.Logger
}

func NewExecExecutor(reporter upgrade.Reporter, pol *policy.Engine, log logx.Logger) *ExecExecutor {
	if log == nil {
		log = logx.Nop()
	}
	return &ExecExecutor{reporter: reporter, policy: pol, log: log}
}

func (e *ExecExecutor) Execute(ctx context.Context, taskID string, action ExecCmdAction) error {
	command := strings.TrimSpace(action.Command)
	if command == "" {
		return e.report(ctx, taskID, upgrade.StatusError, upgrade.ReasonInternal, "cmd is empty")
	}
	timeout := time.Duration(action.TimeoutS) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	if d := e.policy.CheckCommand(command); !d.Allowed {
		e.log.Warn("exec_cmd denied by local policy",
			"task_id", taskID, "reason", d.Reason)
		return e.report(ctx, taskID, upgrade.StatusError, upgrade.ReasonDeniedByPolicy, d.Message())
	}
	if d := e.policy.CheckTimeout(timeout); !d.Allowed {
		e.log.Warn("exec_cmd denied by local policy",
			"task_id", taskID, "reason", d.Reason)
		return e.report(ctx, taskID, upgrade.StatusError, upgrade.ReasonDeniedByPolicy, d.Message())
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.Command("bash", "-c", command)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var output limitedBuffer
	output.limit = 64 << 10
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		return e.report(ctx, taskID, upgrade.StatusError, upgrade.ReasonInternal, "start: "+err.Error())
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		code := 0
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				code = exitErr.ExitCode()
			} else {
				code = -1
			}
		}
		if code != 0 {
			return e.report(ctx, taskID, upgrade.StatusError, "exit_"+fmt.Sprint(code),
				output.String())
		}
		return e.report(ctx, taskID, upgrade.StatusOK, "", output.String())
	case <-runCtx.Done():
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				<-done
			}
		}
		return e.report(ctx, taskID, upgrade.StatusError, "timeout", output.String())
	}
}

func (e *ExecExecutor) report(_ context.Context, taskID, status, reason, detail string) error {
	e.log.Info("exec_cmd finished", "task_id", taskID, "status", status)
	if e.reporter == nil {
		return nil
	}
	return e.reporter.ReportTaskStatus(context.Background(), taskID, 0, upgrade.Report{
		Status: status, Reason: reason, Detail: truncateOutput(detail, 60<<10),
	})
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		return len(p), nil
	}
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.truncated = true
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *limitedBuffer) String() string {
	value := b.buf.String()
	if b.truncated {
		value += "\n...[output truncated]"
	}
	return value
}

func truncateOutput(value string, limit int) string {
	if out, truncated := stringx.TruncBytes(value, limit); truncated {
		return out + "\n...[truncated]"
	}
	return value
}
