package action

import (
	"context"
	"strings"
	"testing"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/policy"
	"github.com/tuxbuddy/manage-agent/internal/upgrade"
)

type captureReporter struct{ last upgrade.Report }

func (c *captureReporter) ReportTaskStatus(_ context.Context, _ string, _ uint64, r upgrade.Report) error {
	c.last = r
	return nil
}

func TestExecExecutorReportsOutput(t *testing.T) {
	reporter := &captureReporter{}
	exec := NewExecExecutor(reporter, nil, logx.Nop())
	if err := exec.Execute(context.Background(), "1", ExecCmdAction{Command: "printf hello"}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	if reporter.last.Status != upgrade.StatusOK || !strings.Contains(reporter.last.Detail, "hello") {
		t.Fatalf("report = %+v", reporter.last)
	}
	if err := exec.Execute(context.Background(), "2", ExecCmdAction{Command: "exit 3"}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	if reporter.last.Status != upgrade.StatusError || !strings.Contains(reporter.last.Reason, "exit_3") {
		t.Fatalf("failure report = %+v", reporter.last)
	}
}

// TestExecExecutorPolicyDenies 验证节点本地策略拒绝 exec_cmd 时，
// 回执 reason 为 denied_by_local_policy，命令未被执行（issue #29）。
func TestExecExecutorPolicyDenies(t *testing.T) {
	reporter := &captureReporter{}
	pol := policy.New(config.PolicyConfig{
		Enable:        true,
		DenyCommands:  []string{"shutdown*"},
		MaxTimeoutSec: 60,
	}, logx.Nop())
	exec := NewExecExecutor(reporter, pol, logx.Nop())

	if err := exec.Execute(context.Background(), "10", ExecCmdAction{Command: "shutdown -h now"}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	if reporter.last.Status != upgrade.StatusError || reporter.last.Reason != upgrade.ReasonDeniedByPolicy {
		t.Fatalf("report = %+v", reporter.last)
	}
	if !strings.Contains(reporter.last.Detail, policy.RejectionPrefix) {
		t.Fatalf("detail = %q, want stable rejection prefix", reporter.last.Detail)
	}

	// 超时超限同样拒绝。
	if err := exec.Execute(context.Background(), "11", ExecCmdAction{Command: "sleep 9999", TimeoutS: 3600}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	if reporter.last.Reason != upgrade.ReasonDeniedByPolicy ||
		!strings.Contains(reporter.last.Detail, "timeout_exceeds_max") {
		t.Fatalf("timeout denial report = %+v", reporter.last)
	}

	// 未命中黑名单的命令不受影响。
	if err := exec.Execute(context.Background(), "12", ExecCmdAction{Command: "printf fine", TimeoutS: 30}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	if reporter.last.Status != upgrade.StatusOK {
		t.Fatalf("allowed command report = %+v", reporter.last)
	}
}
