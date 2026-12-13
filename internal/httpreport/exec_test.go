package httpreport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

func TestExecuteCommandSuccess(t *testing.T) {
	result := ExecuteCommand(context.Background(), t.TempDir(), "echo hello", 5*time.Second, 1024)
	if result.Status != "success" || result.ExitCode != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if !strings.Contains(result.Output, "hello") {
		t.Fatalf("output = %q", result.Output)
	}
}

func TestExecuteCommandNonZeroExit(t *testing.T) {
	result := ExecuteCommand(context.Background(), t.TempDir(), "echo boom >&2; exit 7", 5*time.Second, 1024)
	if result.Status != "failed" || result.ExitCode != 7 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if !strings.Contains(result.Error, "code 7") || !strings.Contains(result.Output, "boom") {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestExecuteCommandTimeout(t *testing.T) {
	started := time.Now()
	result := ExecuteCommand(context.Background(), t.TempDir(), "sleep 10", 150*time.Millisecond, 1024)
	if result.Status != "timeout" {
		t.Fatalf("status = %q", result.Status)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("timeout took too long: %s", elapsed)
	}
	if !strings.Contains(result.Error, "timed out") {
		t.Fatalf("error = %q", result.Error)
	}
}

func TestExecuteCommandTruncatesOutput(t *testing.T) {
	result := ExecuteCommand(context.Background(), t.TempDir(), "printf 'abcdefghij'", 5*time.Second, 4)
	if !strings.HasPrefix(result.Output, "abcd") || !strings.Contains(result.Output, "output truncated") {
		t.Fatalf("output = %q", result.Output)
	}
}

// 宿主机模式只断言启动参数：真正的 chroot 需要 root，测试环境跑不了。
func TestBuildCommandSpecHostRoot(t *testing.T) {
	spec := buildCommandSpec(" /host ", "/opt/manage-agent/data", "df -h")
	if spec.Name != "chroot" {
		t.Fatalf("name = %q", spec.Name)
	}
	want := []string{"/host", "/bin/sh", "-c", "df -h"}
	if len(spec.Args) != len(want) {
		t.Fatalf("args = %v", spec.Args)
	}
	for i := range want {
		if spec.Args[i] != want[i] {
			t.Fatalf("args[%d] = %q, want %q", i, spec.Args[i], want[i])
		}
	}
	// chroot 会把 cwd 切到新根，容器里的 workDir 不能带进去。
	if spec.Dir != "" {
		t.Fatalf("dir = %q", spec.Dir)
	}
	// PATH 必须是宿主机默认值：容器 PATH 首位是 chroot 包装脚本目录，会自我递归。
	if len(spec.Env) != 1 || !strings.HasPrefix(spec.Env[0], "PATH=/usr/local/sbin:") {
		t.Fatalf("env = %v", spec.Env)
	}
}

func TestBuildCommandSpecContainer(t *testing.T) {
	spec := buildCommandSpec("", "/tmp/work", "echo hi")
	if spec.Name != shellPath() || strings.Join(spec.Args, " ") != "-c echo hi" {
		t.Fatalf("spec = %+v", spec)
	}
	if spec.Dir != "/tmp/work" {
		t.Fatalf("dir = %q", spec.Dir)
	}
	if len(spec.Env) == 0 {
		t.Fatal("env should inherit the process environment")
	}
}

func TestExecuteCommandHonorsCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	result := ExecuteCommand(ctx, t.TempDir(), "sleep 10", 30*time.Second, 1024)
	if result.Status != "failed" || !strings.Contains(result.Error, "canceled") {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestCommandWorkerReportsResult(t *testing.T) {
	var report CommandReport
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/command-tasks/42/result", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Agent-Token") != "mat_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Errorf("decode report: %v", err)
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	client.SetAgentToken("mat_test")
	worker := newCommandWorker(client, func() uint64 { return 7 }, t.TempDir(), 1024, "", nil, nil, nil, nil, logx.Nop())
	worker.process(context.Background(), CommandTask{
		ActionID: 42, Title: "echo", CommandLine: "echo worker-output", TimeoutSec: 5,
	})
	if report.Status != "success" || report.ExitCode != 0 || !strings.Contains(report.Output, "worker-output") {
		t.Fatalf("unexpected report: %+v", report)
	}
	if report.StartedAt == 0 || report.FinishedAt == 0 {
		t.Fatalf("missing timestamps: %+v", report)
	}
}
