package httpreport

// diagnosis_capability_test.go required_capability 前置校验测试
// （manage-service#41 判据1：节点先校验并给出明确回执）：
//   - 能力声明来源矩阵：sensor 清单（真相源）/ 内置契约表（清单缺失退化）；
//   - 租约占用矩阵：他人持有且存活 ⇒ 拒收；自持 / 过期 / 持有者已死 ⇒ 放行；
//   - execute 端到端：拒收时 sensor 从未启动、回执 status=failed +
//     reason=unsupported capability=<name>、unload_confirmed 如实为 true，
//     且经 report 路径（Outbox/直传同体）送达控制面。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// manifestForCapabilities 写一份只声明给定能力名的 sensor 清单到 dir。
func manifestForCapabilities(t *testing.T, dir string, capabilities ...string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("exec_path: /opt/manage-agent/plugins/ebpf_sensor/ebpf_sensor\ncapabilities:\n  name: linux.ebpf.sensor\n  probes:\n")
	for i, capability := range capabilities {
		_, _ = fmt.Fprintf(&b, "    - probe: probe_%d\n      capability: %s\n      mode: diagnosis\n", i, capability)
	}
	path := filepath.Join(dir, "ebpf_sensor.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
}

// writeProbeLease 写一份租约文件（跨仓 JSON 契约形态）。
func writeProbeLease(t *testing.T, path string, holder probeLeaseHolder) {
	t.Helper()
	data, err := json.Marshal(holder)
	if err != nil {
		t.Fatalf("marshal lease: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir lease dir: %v", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write lease: %v", err)
	}
}

// ---------------------------------------------------------------------------
// 能力声明来源
// ---------------------------------------------------------------------------

// TestLocalCapabilitySetSources 能力集合来源矩阵：清单可读时以清单为真相源
// （清单没有的能力 = 节点不具备）；清单缺失/无能力块时退化为内置契约表。
func TestLocalCapabilitySetSources(t *testing.T) {
	// 1) 清单声明全集 → manifest 来源，四个诊断能力齐。
	full := t.TempDir()
	manifestForCapabilities(t, full, "ebpf.oncpu", "ebpf.offcpu", "ebpf.blockio", "ebpf.net")
	e := newDiagnosisExecutor(nil, func() uint64 { return 7 },
		config.ControlPlaneConfig{PluginsConfDir: full}, nil, t.TempDir(), nil, logx.Nop())
	set, source := e.localCapabilitySet()
	if source != "manifest" || len(set) != 4 || !set["ebpf.net"] {
		t.Fatalf("full manifest: source=%q set=%v", source, set)
	}

	// 2) 清单缺 ebpf.net（探针被移除）→ 仍以清单为真相源，缺即缺。
	partial := t.TempDir()
	manifestForCapabilities(t, partial, "ebpf.oncpu", "ebpf.offcpu", "ebpf.blockio")
	e.cfg = config.ControlPlaneConfig{PluginsConfDir: partial}
	set, source = e.localCapabilitySet()
	if source != "manifest" || set["ebpf.net"] {
		t.Fatalf("partial manifest should not declare ebpf.net: source=%q set=%v", source, set)
	}

	// 3) 无清单 → 内置契约表兜底（「没有声明信息」≠「声明了不存在」）。
	e.cfg = config.ControlPlaneConfig{PluginsConfDir: t.TempDir()}
	set, source = e.localCapabilitySet()
	if source != "builtin" || !set["ebpf.oncpu"] || !set["ebpf.net"] {
		t.Fatalf("builtin fallback: source=%q set=%v", source, set)
	}
}

// ---------------------------------------------------------------------------
// capabilityReject 拒收矩阵
// ---------------------------------------------------------------------------

// TestCapabilityRejectMatrix 前置校验判定矩阵：能力声明缺失 / 租约被他人
// 占用 → 结构化拒收；自持、过期、持有者已死、未声明能力要求 → 放行。
func TestCapabilityRejectMatrix(t *testing.T) {
	manifestDir := t.TempDir()
	manifestForCapabilities(t, manifestDir, "ebpf.oncpu", "ebpf.offcpu", "ebpf.blockio")
	leasePath := filepath.Join(t.TempDir(), "probe.lease")
	livePID := os.Getpid()

	future := time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)
	past := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)

	cases := []struct {
		name     string
		task     DiagnosisTask
		manifest string // 空 = 不落清单
		lease    *probeLeaseHolder
		wantPass bool
		wantSub  string
	}{
		{name: "清单声明了能力 → 放行",
			task: DiagnosisTask{RequiredCapability: "ebpf.oncpu"}, manifest: manifestDir, wantPass: true},
		{name: "清单未声明 ebpf.net → 拒收",
			task: DiagnosisTask{RequiredCapability: "ebpf.net"}, manifest: manifestDir,
			wantSub: "unsupported capability=ebpf.net: not declared by local capability source (manifest)"},
		{name: "清单缺失 → 内置契约表兜底放行",
			task: DiagnosisTask{RequiredCapability: "ebpf.net"}, wantPass: true},
		{name: "任务未带字段 → 按模板镜像表校验（模板声明 ebpf.net，清单缺失）",
			task: DiagnosisTask{Template: "net_path"}, wantPass: true},
		{name: "任务未带字段且清单未声明 → 拒收",
			task: DiagnosisTask{Template: "net_path"}, manifest: manifestDir,
			wantSub: "unsupported capability=ebpf.net"},
		{name: "租约被他人持有且存活 → 拒收",
			task: DiagnosisTask{RequiredCapability: "ebpf.oncpu"}, manifest: manifestDir,
			lease:   &probeLeaseHolder{Owner: "system-monitor", PID: livePID, ExpiresAt: future},
			wantSub: "unsupported capability=ebpf.oncpu: probe lease held by system-monitor"},
		{name: "本仓 sensor 自持 → 放行",
			task: DiagnosisTask{RequiredCapability: "ebpf.oncpu"}, manifest: manifestDir,
			lease:    &probeLeaseHolder{Owner: leaseOwnerSensor, PID: livePID, ExpiresAt: future},
			wantPass: true},
		{name: "租约已过期 → 放行",
			task: DiagnosisTask{RequiredCapability: "ebpf.oncpu"}, manifest: manifestDir,
			lease:    &probeLeaseHolder{Owner: "system-monitor", PID: livePID, ExpiresAt: past},
			wantPass: true},
		{name: "持有者进程已死 → 放行",
			task: DiagnosisTask{RequiredCapability: "ebpf.oncpu"}, manifest: manifestDir,
			lease:    &probeLeaseHolder{Owner: "system-monitor", PID: deadPID(t), ExpiresAt: future},
			wantPass: true},
		{name: "任务未带字段且模板能力已声明 → 放行",
			task: DiagnosisTask{Template: "cpu_profile"}, manifest: manifestDir, wantPass: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newDiagnosisExecutor(nil, func() uint64 { return 7 },
				config.ControlPlaneConfig{}, nil, t.TempDir(), nil, logx.Nop())
			if tc.manifest != "" {
				e.cfg.PluginsConfDir = tc.manifest
			}
			e.probeLeasePath = leasePath
			if tc.lease != nil {
				writeProbeLease(t, leasePath, *tc.lease)
			} else if err := os.Remove(leasePath); err != nil && !os.IsNotExist(err) {
				t.Fatalf("remove lease: %v", err)
			}
			tplName := tc.task.Template
			if tplName == "" {
				tplName = "cpu_profile"
			}
			tpl, known := diagnosisTemplates[tplName]
			if !known {
				t.Fatalf("test case uses unknown template %q", tplName)
			}
			message := e.capabilityReject(tc.task, tpl)
			if tc.wantPass {
				if message != "" {
					t.Fatalf("expect pass, got reject %q", message)
				}
				return
			}
			if !strings.HasPrefix(message, "unsupported capability=") {
				t.Fatalf("reject message = %q, want reason=unsupported capability=", message)
			}
			if !strings.Contains(message, tc.wantSub) {
				t.Fatalf("reject message = %q, want substring %q", message, tc.wantSub)
			}
		})
	}
}

// deadPID 返回一个必然不存活的 pid：起一个立即退出的子进程并等待回收，
// 其 pid 在用例窗口内不再存活（恰被复用则跳过该用例）。
func deadPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("true")
	if err := cmd.Start(); err != nil {
		t.Skipf("start probe process: %v", err)
	}
	pid := cmd.Process.Pid
	_ = cmd.Wait()
	if pidAlive(pid) {
		t.Skipf("pid %d unexpectedly reused", pid)
	}
	return pid
}

// ---------------------------------------------------------------------------
// execute 端到端：拒收回执走 report 路径
// ---------------------------------------------------------------------------

// TestExecuteRejectsUnsupportedCapability 端到端（判据1）：清单未声明
// ebpf.net 的节点收到 net_path 任务 → 结构化 failed 回执（reason=
// unsupported capability=<name>）、sensor 从未启动、回执经 report 路径
// （HTTP 载荷与控制面契约同构）送达。
func TestExecuteRejectsUnsupportedCapability(t *testing.T) {
	var resultBody []byte
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/diagnosis-tasks/21/result", func(w http.ResponseWriter, r *http.Request) {
		resultBody, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("client: %v", err)
	}

	sensor := newFakeSensor(t, commonFakeSensorPrologue+"\nwhile :; do sleep 0.2 & wait $!; done\n")
	manifestDir := t.TempDir()
	manifestForCapabilities(t, manifestDir, "ebpf.oncpu", "ebpf.offcpu", "ebpf.blockio")

	e := testExecutor(client, sensor.bin, t.TempDir(), nil, nil)
	e.cfg.PluginsConfDir = manifestDir
	e.probeLeasePath = filepath.Join(t.TempDir(), "probe.lease")

	report := e.execute(newDiagnosisRun(context.Background(), DiagnosisTask{
		TaskID: 21, AttemptID: 1, Template: "net_path", DurationSec: 60,
		RequiredCapability: "ebpf.net", RiskLevel: "high",
	}))
	if report.Status != "failed" || !strings.HasPrefix(report.Message, "unsupported capability=ebpf.net") {
		t.Fatalf("report = %+v", report)
	}
	if !report.UnloadConfirmed {
		t.Fatal("能力拒收时节点从未挂载探针，unload_confirmed 应为 true")
	}
	if _, err := os.Stat(sensor.argsLog); !os.IsNotExist(err) {
		t.Fatal("能力拒收不应启动 sensor")
	}
	// 回执经 report 路径送达（与控制面 reportAgentDiagnosisTask 请求体同构）。
	if err := deliverDiagnosisReport(context.Background(), nil, client, 7, 21, report, logx.Nop()); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(resultBody, &payload); err != nil {
		t.Fatalf("result body: %v (%s)", err, resultBody)
	}
	var status, message string
	_ = json.Unmarshal(payload["status"], &status)
	_ = json.Unmarshal(payload["message"], &message)
	if status != "failed" || !strings.Contains(message, "unsupported capability=ebpf.net") {
		t.Fatalf("回执 status=%q message=%q", status, message)
	}
	if _, ok := payload["unload_confirmed"]; !ok {
		t.Fatalf("回执缺少 unload_confirmed: %s", resultBody)
	}
}

// TestExecuteRejectsProbeLeaseOccupied 租约被他人占用 → 拒收且 sensor 不
// 启动（system-monitor#50 口径：占用 ⇒ unsupported，非半执行失败）。
func TestExecuteRejectsProbeLeaseOccupied(t *testing.T) {
	sensor := newFakeSensor(t, commonFakeSensorPrologue+"\nwhile :; do sleep 0.2 & wait $!; done\n")
	e := testExecutor(nil, sensor.bin, t.TempDir(), nil, nil)
	leasePath := filepath.Join(t.TempDir(), "probe.lease")
	writeProbeLease(t, leasePath, probeLeaseHolder{
		Owner: "system-monitor", PID: os.Getpid(),
		ExpiresAt: time.Now().Add(5 * time.Minute).UTC().Format(time.RFC3339),
	})
	e.probeLeasePath = leasePath

	report := e.execute(newDiagnosisRun(context.Background(), DiagnosisTask{
		TaskID: 22, Template: "cpu_profile", DurationSec: 60,
		RequiredCapability: "ebpf.oncpu",
	}))
	if report.Status != "failed" ||
		!strings.Contains(report.Message, "unsupported capability=ebpf.oncpu") ||
		!strings.Contains(report.Message, "probe lease held by system-monitor") {
		t.Fatalf("report = %+v", report)
	}
	if !report.UnloadConfirmed {
		t.Fatal("租约拒收时未挂载探针，unload_confirmed 应为 true")
	}
	if _, err := os.Stat(sensor.argsLog); !os.IsNotExist(err) {
		t.Fatal("租约占用拒收不应启动 sensor")
	}
}
