package httpreport

import (
	"context"
	"strings"
	"testing"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-plugins/policy"
)

// TestB06LocalAuthority exercises the node decision before any plugin call,
// command dispatch or restart. The command and controller are inert fixtures.
func TestB06LocalAuthority(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	names := []string{"command", "plugin_action", "restart", "upgrade", "config_push", "config_fetch", "run_artifact", "package_install", "file_pull"}
	pol := policy.New(config.PolicyConfig{Enable: true, Version: "b06", DenyActions: names}, logx.Nop())
	c := &fakePluginController{}
	cfg := config.ControlPlaneConfig{AllowPluginManagement: true}
	denied := func(task OpsTask) {
		t.Helper()
		report, restart := executeOpsTask(ctx, cfg, dir, task, nil, 0, logx.Nop(), c, pol)
		if report.Status != OpsStatusDenied || !strings.HasPrefix(report.Message, policy.RejectionPrefix) || restart || c.lastAction != "" {
			t.Fatalf("%s: missing local veto or controller reached", task.Action)
		}
	}
	for _, action := range names[2:] {
		denied(taskFor(action, nil))
	}
	for _, action := range []string{"enable", "disable", "run", "stop", "configure", "install", "uninstall"} {
		denied(taskFor("plugin_action", pluginActionPayload{Action: action, Plugin: "security-sensor"}))
	}
	ch := make(chan CommandReport, 1)
	client, err := newPolicyTestClient(t, func(r CommandReport) { ch <- r })
	if err != nil {
		t.Fatal(err)
	}
	worker := newCommandWorker(client, func() uint64 { return 7 }, dir, 1024, "", nil, nil, pol, nil, logx.Nop())
	worker.process(ctx, CommandTask{ActionID: 99, CommandLine: "true", TimeoutSec: 5})
	select {
	case r := <-ch:
		if r.Status != ReportStatusDenied || !strings.HasPrefix(r.Error, policy.RejectionPrefix) {
			t.Fatal("missing command rejection")
		}
	default:
		t.Fatal("no command receipt")
	}
}
