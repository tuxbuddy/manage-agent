package httpreport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/policy"
)

// newPolicyTestClient 构造一个把命令结果回执捕获下来的 Client。
func newPolicyTestClient(t *testing.T, capture func(CommandReport)) (*Client, error) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/command-tasks/99/result", func(w http.ResponseWriter, r *http.Request) {
		var report CommandReport
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
		}
		capture(report)
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
}

func TestCommandWorkerPolicyDeniesCommand(t *testing.T) {
	var got CommandReport
	client, err := newPolicyTestClient(t, func(r CommandReport) { got = r })
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	client.SetAgentToken("")
	pol := policy.New(config.PolicyConfig{
		Enable:       true,
		DenyCommands: []string{"mkfs*"},
	}, logx.Nop())

	worker := newCommandWorker(client, func() uint64 { return 7 }, t.TempDir(), 1024, "", nil, nil, pol, nil, logx.Nop())
	worker.process(context.Background(), CommandTask{ActionID: 99, CommandLine: "mkfs.ext4 /dev/sda1", TimeoutSec: 5})

	if got.Status != ReportStatusDenied {
		t.Fatalf("status = %q, want %q (report=%+v)", got.Status, ReportStatusDenied, got)
	}
	if !strings.HasPrefix(got.Error, policy.RejectionPrefix) {
		t.Fatalf("error = %q, want prefix %q", got.Error, policy.RejectionPrefix)
	}
	if !strings.Contains(got.Error, "command_denied_by_pattern") {
		t.Fatalf("error lacks stable reason: %q", got.Error)
	}
}

func TestCommandWorkerPolicyDeniesTimeout(t *testing.T) {
	var got CommandReport
	client, err := newPolicyTestClient(t, func(r CommandReport) { got = r })
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	pol := policy.New(config.PolicyConfig{Enable: true, MaxTimeoutSec: 10}, logx.Nop())
	worker := newCommandWorker(client, func() uint64 { return 7 }, t.TempDir(), 1024, "", nil, nil, pol, nil, logx.Nop())
	worker.process(context.Background(), CommandTask{ActionID: 99, CommandLine: "sleep 9999", TimeoutSec: 3600})

	if got.Status != ReportStatusDenied || !strings.Contains(got.Error, "timeout_exceeds_max") {
		t.Fatalf("report = %+v", got)
	}
}

func TestCommandWorkerPolicyAllows(t *testing.T) {
	var got CommandReport
	client, err := newPolicyTestClient(t, func(r CommandReport) { got = r })
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	pol := policy.New(config.PolicyConfig{
		Enable:       true,
		DenyCommands: []string{"mkfs*"},
	}, logx.Nop())
	worker := newCommandWorker(client, func() uint64 { return 7 }, t.TempDir(), 1024, "", nil, nil, pol, nil, logx.Nop())
	worker.process(context.Background(), CommandTask{ActionID: 99, CommandLine: "echo policy-allows-me", TimeoutSec: 5})

	if got.Status != "success" || !strings.Contains(got.Output, "policy-allows-me") {
		t.Fatalf("allowed command misreported: %+v", got)
	}
}

func TestOpsTaskPolicyDeniesAction(t *testing.T) {
	pol := policy.New(config.PolicyConfig{
		Enable:      true,
		DenyActions: []string{"upgrade", "restart"},
	}, logx.Nop())

	report, restart := executeOpsTask(context.Background(), config.ControlPlaneConfig{AllowRestart: true}, t.TempDir(),
		taskFor("restart", nil), nil, 0, logx.Nop(), nil, pol)
	if report.Status != OpsStatusDenied || restart {
		t.Fatalf("restart report = %+v restart=%v", report, restart)
	}
	if !strings.HasPrefix(report.Message, policy.RejectionPrefix) {
		t.Fatalf("message = %q", report.Message)
	}

	report, _ = executeOpsTask(context.Background(), config.ControlPlaneConfig{}, t.TempDir(),
		taskFor("upgrade", upgradePayload{ArtifactID: 1}), nil, 0, logx.Nop(), nil, pol)
	if report.Status != OpsStatusDenied {
		t.Fatalf("upgrade report = %+v", report)
	}
}

func TestOpsTaskPolicyAllowsAndDeniesByCommand(t *testing.T) {
	root := t.TempDir()
	cfg := config.ControlPlaneConfig{OpsApplyRoot: root}
	shadowPath := filepath.Join(root, "etc", "shadow") // config_fetch 的 /etc/shadow 经 OpsApplyRoot 解析后的真实路径
	pol := policy.New(config.PolicyConfig{
		Enable:        true,
		DenyCommands:  []string{"systemctl restart *"},
		RestrictPaths: []string{root},
		DenyPaths:     []string{shadowPath},
	}, logx.Nop())

	// 允许的路径与命令族照常执行（files-only，不依赖测试机上有 systemctl）。
	report, _ := executeOpsTask(context.Background(), cfg, t.TempDir(),
		taskFor("config_push", configPushPayload{
			Files: []NodeConfigFile{{Path: "/etc/demo-policy.conf", Content: "ok", Mode: "0644"}},
		}), nil, 0, logx.Nop(), nil, pol)
	if report.Status != "success" {
		t.Fatalf("config_push denied unexpectedly: %+v", report)
	}

	// 黑名单命令（同时要能通过 agent 内置的 config 命令白名单，才能到策略层）：
	// 整个动作被拒，文件也不能已经落盘（先裁决后写盘）。
	report, _ = executeOpsTask(context.Background(), cfg, t.TempDir(),
		taskFor("config_push", configPushPayload{
			Files:    []NodeConfigFile{{Path: "/etc/should-not-exist.conf", Content: "x", Mode: "0644"}},
			Commands: []string{"systemctl restart evil-unit"},
		}), nil, 0, logx.Nop(), nil, pol)
	if report.Status != OpsStatusDenied || !strings.Contains(report.Message, "command_denied_by_pattern") {
		t.Fatalf("config_push report = %+v", report)
	}
	if fileExists(filepath.Join(root, "etc/should-not-exist.conf")) {
		t.Fatal("file must not be written when policy denies a command")
	}

	// config_fetch 命中 deny_paths 被拒（策略看到的是 OpsApplyRoot 解析后的路径）。
	report, _ = executeOpsTask(context.Background(), cfg, t.TempDir(),
		taskFor("config_fetch", configFetchPayload{Paths: []string{"/etc/shadow"}}),
		nil, 0, logx.Nop(), nil, pol)
	if report.Status != OpsStatusDenied || !strings.Contains(report.Message, "path_denied") {
		t.Fatalf("config_fetch report = %+v", report)
	}

	// restrict_paths：写入解析后落在白名单前缀之外被拒。
	other := t.TempDir()
	cfgOutside := config.ControlPlaneConfig{OpsApplyRoot: other}
	report, _ = executeOpsTask(context.Background(), cfgOutside, t.TempDir(),
		taskFor("config_push", configPushPayload{
			Files: []NodeConfigFile{{Path: "/etc/outside.conf", Content: "x", Mode: "0644"}},
		}), nil, 0, logx.Nop(), nil, pol)
	if report.Status != OpsStatusDenied || !strings.Contains(report.Message, "path_outside_restrict_paths") {
		t.Fatalf("config_push outside restrict_paths = %+v", report)
	}

	// file_pull 命中 deny_paths 被拒（local_path 原样参与裁决）。
	report, _ = executeOpsTask(context.Background(), cfg, t.TempDir(),
		taskFor("file_pull", map[string]string{"local_path": shadowPath}),
		nil, 0, logx.Nop(), nil, pol)
	if report.Status != OpsStatusDenied || !strings.Contains(report.Message, "path_denied") {
		t.Fatalf("file_pull report = %+v", report)
	}
}
