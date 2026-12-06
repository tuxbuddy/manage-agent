package httpreport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/yi-nology/manage-agent/internal/config"
)

func taskFor(action string, payload any) OpsTask {
	raw, _ := json.Marshal(payload)
	return OpsTask{TargetID: 1, TaskID: 2, Action: action, Payload: raw, TimeoutSec: 30}
}

func TestConfigPushAndFetch(t *testing.T) {
	root := t.TempDir()
	cfg := config.ControlPlaneConfig{OpsApplyRoot: root}
	report, restart := executeOpsTask(context.Background(), cfg, t.TempDir(),
		taskFor("config_push", configPushPayload{Files: []NodeConfigFile{
			{Path: "/etc/demo.conf", Content: "hello", Mode: "0640"},
		}}), nil, 0, zap.NewNop())
	if report.Status != "success" || restart {
		t.Fatalf("push report = %+v restart=%v", report, restart)
	}
	data, err := os.ReadFile(filepath.Join(root, "etc", "demo.conf"))
	if err != nil || string(data) != "hello" {
		t.Fatalf("pushed content = %q err %v", data, err)
	}

	report, _ = executeOpsTask(context.Background(), cfg, t.TempDir(),
		taskFor("config_fetch", configFetchPayload{Paths: []string{"/etc/demo.conf"}}), nil, 0, zap.NewNop())
	if report.Status != "success" {
		t.Fatalf("fetch report = %+v", report)
	}
	var result struct {
		Files []struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		} `json:"files"`
	}
	if err := json.Unmarshal(report.Result, &result); err != nil || len(result.Files) != 1 ||
		result.Files[0].Content != "hello" {
		t.Fatalf("fetch result = %+v err %v", result, err)
	}
}

func TestConfigPushRejectsTraversal(t *testing.T) {
	cfg := config.ControlPlaneConfig{OpsApplyRoot: t.TempDir()}
	report, _ := executeOpsTask(context.Background(), cfg, t.TempDir(),
		taskFor("config_push", configPushPayload{Files: []NodeConfigFile{
			{Path: "/etc/../../secret", Content: "x"},
		}}), nil, 0, zap.NewNop())
	if report.Status != "failed" {
		t.Fatalf("traversal accepted: %+v", report)
	}
}

func TestRunArtifactExecutesAndVerifiesSHA(t *testing.T) {
	script := []byte("#!/bin/sh\necho hello-artifact\n")
	sum := sha256.Sum256(script)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(script)
	}))
	defer server.Close()

	report, restart := executeOpsTask(context.Background(), config.ControlPlaneConfig{},
		t.TempDir(), taskFor("run_artifact", runArtifactPayload{
			URL: server.URL + "/run.sh", SHA256: hex.EncodeToString(sum[:]), Filename: "run.sh",
			Interpreter: "sh", TimeoutSec: 10,
		}), nil, 0, zap.NewNop())
	if report.Status != "success" || restart {
		t.Fatalf("run report = %+v", report)
	}
	var result programResult
	if err := json.Unmarshal(report.Result, &result); err != nil || result.ExitCode != 0 ||
		result.Stdout != "hello-artifact\n" {
		t.Fatalf("run result = %+v err %v", result, err)
	}

	report, _ = executeOpsTask(context.Background(), config.ControlPlaneConfig{},
		t.TempDir(), taskFor("run_artifact", runArtifactPayload{
			URL: server.URL + "/run.sh", SHA256: "deadbeef", Filename: "run.sh",
		}), nil, 0, zap.NewNop())
	if report.Status != "failed" {
		t.Fatalf("bad sha accepted: %+v", report)
	}
}

func TestOpsGuards(t *testing.T) {
	report, _ := executeOpsTask(context.Background(), config.ControlPlaneConfig{},
		t.TempDir(), taskFor("restart", map[string]any{}), nil, 0, zap.NewNop())
	if report.Status != "failed" {
		t.Fatalf("restart without allow = %+v", report)
	}
	report, _ = executeOpsTask(context.Background(), config.ControlPlaneConfig{},
		t.TempDir(), taskFor("package_install", packageInstallPayload{Packages: []string{"nginx"}}),
		nil, 0, zap.NewNop())
	if report.Status != "failed" {
		t.Fatalf("package install without allow = %+v", report)
	}
	report, _ = executeOpsTask(context.Background(), config.ControlPlaneConfig{},
		t.TempDir(), taskFor("package_install", packageInstallPayload{Packages: []string{"bad name;rm"}}),
		nil, 0, zap.NewNop())
	if report.Status != "failed" {
		t.Fatalf("invalid package name accepted = %+v", report)
	}
}

func TestExecuteProgramTimeout(t *testing.T) {
	result := executeProgram(context.Background(), t.TempDir(), "sh",
		[]string{"-c", "sleep 5"}, nil, 100*time.Millisecond, 1024)
	if result.ExitCode != 124 {
		t.Fatalf("timeout exit = %+v", result)
	}
}

func TestParsePackageLines(t *testing.T) {
	rows := parsePackageLines("nginx|1.24.0|1.el9|x86_64\nbash|5.1.8|1.el9|x86_64\n", "rpm", true)
	if len(rows) != 2 || rows[0].Name != "nginx" || rows[0].Release != "1.el9" || rows[0].Arch != "x86_64" {
		t.Fatalf("rpm rows = %+v", rows)
	}
	rows = parsePackageLines("curl|7.88.1-10+deb12u5|amd64\n", "deb", false)
	if len(rows) != 1 || rows[0].Version != "7.88.1" || rows[0].Release != "10+deb12u5" {
		t.Fatalf("deb rows = %+v", rows)
	}
}
