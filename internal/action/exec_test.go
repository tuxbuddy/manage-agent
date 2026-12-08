package action

import (
	"context"
	"strings"
	"testing"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/upgrade"
)

type captureReporter struct{ last upgrade.Report }

func (c *captureReporter) ReportTaskStatus(_ context.Context, _ string, _ uint64, r upgrade.Report) error {
	c.last = r
	return nil
}

func TestExecExecutorReportsOutput(t *testing.T) {
	reporter := &captureReporter{}
	exec := NewExecExecutor(reporter, logx.Nop())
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
