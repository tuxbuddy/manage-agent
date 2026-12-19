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
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/plugin"
	"github.com/tuxbuddy/manage-agent/internal/taskrunner"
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
		}}), nil, 0, logx.Nop(), nil, nil)
	if report.Status != "success" || restart {
		t.Fatalf("push report = %+v restart=%v", report, restart)
	}
	data, err := os.ReadFile(filepath.Join(root, "etc", "demo.conf"))
	if err != nil || string(data) != "hello" {
		t.Fatalf("pushed content = %q err %v", data, err)
	}

	report, _ = executeOpsTask(context.Background(), cfg, t.TempDir(),
		taskFor("config_fetch", configFetchPayload{Paths: []string{"/etc/demo.conf"}}), nil, 0, logx.Nop(), nil, nil)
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
		}}), nil, 0, logx.Nop(), nil, nil)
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
		}), nil, 0, logx.Nop(), nil, nil)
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
		}), nil, 0, logx.Nop(), nil, nil)
	if report.Status != "failed" {
		t.Fatalf("bad sha accepted: %+v", report)
	}
}

// TestRunArtifactWorkdirCleanedAfterRun 验收 #117：缺省（keep_artifact_workdir
// 缺省 false）执行成功与失败（SHA 校验失败）后工作目录均不存在；
// keep_artifact_workdir=true 时目录保留，交给 WorkDirCleaner 按 TTL 回收。
func TestRunArtifactWorkdirCleanedAfterRun(t *testing.T) {
	script := []byte("#!/bin/sh\necho hello-artifact\n")
	sum := sha256.Sum256(script)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(script)
	}))
	defer server.Close()

	// 成功后目录不存在。
	dataDir := t.TempDir()
	cfg := config.ControlPlaneConfig{}
	report, _ := executeOpsTask(context.Background(), cfg, dataDir,
		taskFor("run_artifact", runArtifactPayload{
			URL: server.URL + "/run.sh", SHA256: hex.EncodeToString(sum[:]), Filename: "run.sh",
			Interpreter: "sh", TimeoutSec: 10,
		}), nil, 0, logx.Nop(), nil, nil)
	if report.Status != "success" {
		t.Fatalf("run report = %+v", report)
	}
	workDir := filepath.Join(artifactDirectory(cfg, dataDir), "task-1")
	if _, err := os.Stat(workDir); !os.IsNotExist(err) {
		t.Fatalf("workdir should be removed after success, err=%v", err)
	}

	// 失败（下载了但 SHA 不符）后目录同样不存在——半成品一并清掉。
	dataDir = t.TempDir()
	cfg = config.ControlPlaneConfig{}
	report, _ = executeOpsTask(context.Background(), cfg, dataDir,
		taskFor("run_artifact", runArtifactPayload{
			URL: server.URL + "/run.sh", SHA256: "deadbeef", Filename: "run.sh",
		}), nil, 0, logx.Nop(), nil, nil)
	if report.Status != "failed" {
		t.Fatalf("bad sha accepted: %+v", report)
	}
	workDir = filepath.Join(artifactDirectory(cfg, dataDir), "task-1")
	if _, err := os.Stat(workDir); !os.IsNotExist(err) {
		t.Fatalf("workdir should be removed after failed verification, err=%v", err)
	}

	// keep_artifact_workdir=true：目录保留（排障），由清理器按 TTL 兜底。
	dataDir = t.TempDir()
	cfg = config.ControlPlaneConfig{KeepArtifactWorkdir: true}
	report, _ = executeOpsTask(context.Background(), cfg, dataDir,
		taskFor("run_artifact", runArtifactPayload{
			URL: server.URL + "/run.sh", SHA256: hex.EncodeToString(sum[:]), Filename: "run.sh",
			Interpreter: "sh", TimeoutSec: 10,
		}), nil, 0, logx.Nop(), nil, nil)
	if report.Status != "success" {
		t.Fatalf("keep run report = %+v", report)
	}
	workDir = filepath.Join(artifactDirectory(cfg, dataDir), "task-1")
	if _, err := os.Stat(workDir); err != nil {
		t.Fatalf("workdir should be kept with keep_artifact_workdir=true: %v", err)
	}

	// 清理器把保留目录按 TTL 回收：TTL=0 → 缺省 24h，这里用已过期 mtime
	// 验证扫描根覆盖 artifacts 目录。
	cleaner := taskrunner.NewWorkDirCleaner(artifactDirectory(cfg, dataDir), time.Nanosecond, time.Second, logx.Nop())
	removed, err := cleaner.SweepOnce()
	if err != nil || removed == 0 {
		t.Fatalf("cleaner should sweep kept workdir, removed=%d err=%v", removed, err)
	}
	if _, err := os.Stat(workDir); !os.IsNotExist(err) {
		t.Fatalf("kept workdir should be removed by cleaner, err=%v", err)
	}
}

func TestOpsGuards(t *testing.T) {
	report, _ := executeOpsTask(context.Background(), config.ControlPlaneConfig{},
		t.TempDir(), taskFor("restart", map[string]any{}), nil, 0, logx.Nop(), nil, nil)
	if report.Status != "failed" {
		t.Fatalf("restart without allow = %+v", report)
	}
	report, _ = executeOpsTask(context.Background(), config.ControlPlaneConfig{},
		t.TempDir(), taskFor("package_install", packageInstallPayload{Packages: []string{"nginx"}}),
		nil, 0, logx.Nop(), nil, nil)
	if report.Status != "failed" {
		t.Fatalf("package install without allow = %+v", report)
	}
	report, _ = executeOpsTask(context.Background(), config.ControlPlaneConfig{},
		t.TempDir(), taskFor("package_install", packageInstallPayload{Packages: []string{"bad name;rm"}}),
		nil, 0, logx.Nop(), nil, nil)
	if report.Status != "failed" {
		t.Fatalf("invalid package name accepted = %+v", report)
	}
}

type fakePluginController struct {
	snapshot    []plugin.Status
	lastAction  string
	reloadCount int
	reloadErr   error
}

func (f *fakePluginController) Snapshot() []plugin.Status { return f.snapshot }
func (f *fakePluginController) RunNow(name string) error {
	f.lastAction = "run:" + name
	return nil
}
func (f *fakePluginController) StopNow(name string) error {
	f.lastAction = "stop:" + name
	return nil
}
func (f *fakePluginController) Reload(name string) error {
	f.lastAction = "reload:" + name
	f.reloadCount++
	return f.reloadErr
}

func (f *fakePluginController) SetEnabled(name string, enabled bool) error {
	if enabled {
		f.lastAction = "enable:" + name
	} else {
		f.lastAction = "disable:" + name
	}
	return nil
}

func TestPluginConfigureMergesManifestAndRestarts(t *testing.T) {
	confDir := t.TempDir()
	manifest := filepath.Join(confDir, "relay.yaml")
	existing := `# 注释保留
name: relay
mode: daemon
exec_path: /opt/manage-agent/plugins/relay/relay
enable: false
run_on_boot: true
relay:
  enabled: false
`
	if err := os.WriteFile(manifest, []byte(existing), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.ControlPlaneConfig{AllowPluginManagement: true, PluginsConfDir: confDir}
	incoming := `name: relay
enable: true
relay:
  enabled: true
  node_id: /a/b
`
	controller := &fakePluginController{}
	report, restart := executeOpsTask(context.Background(), cfg, t.TempDir(),
		taskFor("plugin_action", pluginActionPayload{Action: "configure", Plugin: "relay", Config: incoming}),
		nil, 0, logx.Nop(), controller, nil)
	if report.Status != "success" || restart {
		t.Fatalf("configure report = %+v restart=%v", report, restart)
	}
	if controller.lastAction != "reload:relay" || controller.reloadCount != 1 {
		t.Fatalf("configure did not hot reload plugin: last=%q reloads=%d", controller.lastAction, controller.reloadCount)
	}
	raw, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("merged yaml invalid: %v\n%s", err, raw)
	}
	if parsed["enable"] != true || parsed["exec_path"] != "/opt/manage-agent/plugins/relay/relay" {
		t.Fatalf("manifest fields wrong after merge: %s", raw)
	}
	if !strings.Contains(string(raw), "# 注释保留") {
		t.Fatalf("comment lost after merge: %s", raw)
	}
	nested, ok := parsed["relay"].(map[string]any)
	if !ok || nested["enabled"] != true || nested["node_id"] != "/a/b" {
		t.Fatalf("relay block = %#v raw=%s", parsed["relay"], raw)
	}

	// name 与目标插件不一致必须拒绝（防误写他插件清单）。
	bad := `name: other
enable: true
`
	report, _ = executeOpsTask(context.Background(), cfg, t.TempDir(),
		taskFor("plugin_action", pluginActionPayload{Action: "configure", Plugin: "relay", Config: bad}),
		nil, 0, logx.Nop(), &fakePluginController{}, nil)
	if report.Status != "failed" || !strings.Contains(report.Message, "does not match") {
		t.Fatalf("mismatched name accepted: %+v", report)
	}
	// 不存在的插件清单必须失败（先 install）。
	report, _ = executeOpsTask(context.Background(), cfg, t.TempDir(),
		taskFor("plugin_action", pluginActionPayload{Action: "configure", Plugin: "ghost", Config: "enable: true"}),
		nil, 0, logx.Nop(), &fakePluginController{}, nil)
	if report.Status != "failed" || !strings.Contains(report.Message, "not found") {
		t.Fatalf("missing manifest accepted: %+v", report)
	}
}

func TestPluginActionContract(t *testing.T) {
	controller := &fakePluginController{snapshot: []plugin.Status{{
		Name: "demo", Enabled: true, Status: "idle", Cron: "* * * * * *",
	}}}
	report, _ := executeOpsTask(context.Background(), config.ControlPlaneConfig{}, t.TempDir(),
		taskFor("plugin_action", pluginActionPayload{Action: "list"}), nil, 0, logx.Nop(), controller, nil)
	if report.Status != "failed" {
		t.Fatalf("plugin action without allow = %+v", report)
	}

	enabled := config.ControlPlaneConfig{AllowPluginManagement: true}
	report, _ = executeOpsTask(context.Background(), enabled, t.TempDir(),
		taskFor("plugin_action", pluginActionPayload{Action: "list"}), nil, 0, logx.Nop(), controller, nil)
	if report.Status != "success" || !strings.Contains(string(report.Result), `"demo"`) {
		t.Fatalf("plugin list = %+v", report)
	}

	report, _ = executeOpsTask(context.Background(), enabled, t.TempDir(),
		taskFor("plugin_action", pluginActionPayload{Action: "run", Plugin: "demo"}), nil, 0,
		logx.Nop(), controller, nil)
	if report.Status != "success" || controller.lastAction != "run:demo" {
		t.Fatalf("plugin run = %+v action=%q", report, controller.lastAction)
	}

	report, _ = executeOpsTask(context.Background(), enabled, t.TempDir(),
		taskFor("plugin_action", pluginActionPayload{Action: "enable"}), nil, 0, logx.Nop(), controller, nil)
	if report.Status != "failed" {
		t.Fatalf("plugin enable without name = %+v", report)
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

func TestPluginInstallAndUninstall(t *testing.T) {
	payload := []byte("#!/bin/sh\nexit 0\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agents/7/artifacts/3/download" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	confDir := t.TempDir()
	dataDir := t.TempDir()
	cfg := config.ControlPlaneConfig{
		BaseURL: server.URL, AgentToken: "t", AllowPluginManagement: true,
		PluginsConfDir: confDir, InsecureSkipVerify: true,
	}
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	report, restart := executeOpsTask(context.Background(), cfg, dataDir,
		taskFor("plugin_action", pluginActionPayload{
			Plugin: "demo", Action: "install", ArtifactID: 3, Filename: "demo.sh",
			Config: "name: demo\ncron: '0 */5 * * * *'\ntimeout: 30\n", Enable: true,
		}), client, 7, logx.Nop(), &fakePluginController{}, nil)
	if report.Status != "success" || !restart {
		t.Fatalf("install = %+v restart=%v", report, restart)
	}
	configPath := filepath.Join(confDir, "demo.yaml")
	raw, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read plugin config: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, "exec_path: ") || !strings.Contains(text, "enable: true") ||
		!strings.Contains(text, "cron:") {
		t.Fatalf("plugin config = %s", text)
	}
	binaryPath := filepath.Join(dataDir, "plugins", "bin", "demo.sh")
	if data, err := os.ReadFile(binaryPath); err != nil || string(data) != string(payload) {
		t.Fatalf("binary = %q err %v", data, err)
	}
	if info, err := os.Stat(binaryPath); err != nil || info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("binary not executable: %v", err)
	}

	report, restart = executeOpsTask(context.Background(), cfg, dataDir,
		taskFor("plugin_action", pluginActionPayload{Plugin: "demo", Action: "uninstall"}),
		client, 7, logx.Nop(), &fakePluginController{}, nil)
	if report.Status != "success" || !restart {
		t.Fatalf("uninstall = %+v restart=%v", report, restart)
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("plugin config still exists: %v", err)
	}
	if _, err := os.Stat(binaryPath); !os.IsNotExist(err) {
		t.Fatalf("plugin binary still exists: %v", err)
	}
}
