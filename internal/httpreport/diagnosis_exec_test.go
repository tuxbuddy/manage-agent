package httpreport

// diagnosis_exec_test.go 诊断执行器测试（manage-agent#66 判据）：
// 模板映射矩阵（4 模板 + 非白名单拒绝）、策略拒绝（DENIED_BY_LOCAL_POLICY）、
// duration/-ttl 接线、证据字节上限、取消 → 卸载确认（测试内构造假 sensor
// 可执行文件）、回传载荷形态与 manage-service 契约一致、幂等回传。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/policy"
)

// fakeSensor 是测试用的假 ebpf-sensor：记录收到的参数与 pid，按注入的
// 探针行为发射 JSON Lines，收到 SIGTERM 优雅退出（与真 sensor 的
// signalContext 语义一致）。
type fakeSensor struct {
	bin     string
	argsLog string
	pidFile string
}

// newFakeSensor 构造假 sensor 可执行文件。script 是函数体（不含 shebang），
// {{DIR}} 会替换为本测试的临时目录。
func newFakeSensor(t *testing.T, script string) *fakeSensor {
	t.Helper()
	dir := t.TempDir()
	full := strings.ReplaceAll(script, "{{DIR}}", dir)
	bin := filepath.Join(dir, "ebpf_sensor")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+full+"\n"), 0o755); err != nil {
		t.Fatalf("write fake sensor: %v", err)
	}
	return &fakeSensor{
		bin:     bin,
		argsLog: filepath.Join(dir, "args.log"),
		pidFile: filepath.Join(dir, "pid"),
	}
}

// commonFakeSensorPrologue 是所有假 sensor 的公共前缀：记录参数与 pid、
// 装 TERM/INT 陷阱优雅退出。
const commonFakeSensorPrologue = `echo "$@" >> "{{DIR}}/args.log"
echo $$ > "{{DIR}}/pid"
fake_term() { printf '%s\n' '{"record":"probe.status","probe":"stub","phase":"closed"}'; exit 0; }
trap fake_term TERM INT
`

// waitFakeSensorStarted 等假 sensor 起来（pid 文件落盘），返回其 pid。
func waitFakeSensorStarted(t *testing.T, sensor *fakeSensor) int {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(sensor.pidFile)
		if err == nil && len(strings.TrimSpace(string(data))) > 0 {
			pid := 0
			if _, err := fmt.Sscanf(strings.TrimSpace(string(data)), "%d", &pid); err == nil && pid > 0 {
				return pid
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("fake sensor did not start")
	return 0
}

func waitForDiagnosis(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func testExecutor(client *Client, sensorBin, dataDir string, pol *policy.Engine,
	appCfg *config.Config,
) *diagnosisExecutor {
	e := newDiagnosisExecutor(client, func() uint64 { return 7 },
		config.ControlPlaneConfig{}, appCfg, dataDir, pol, logx.Nop())
	e.sensorBin = sensorBin
	// 测试用小时间参数：TTL/强停/静默窗口压缩到毫秒级。
	e.ttlGrace = time.Second
	e.stopAfter = 1500 * time.Millisecond
	e.stopGrace = 3 * time.Second
	e.earlySettle = 200 * time.Millisecond
	return e
}

// ---------------------------------------------------------------------------
// 模板映射矩阵
// ---------------------------------------------------------------------------

// TestBuildSensorArgsTemplateMatrix 覆盖 4 个白名单模板 → sensor 命令行的
// 映射（含参数白名单与非法参数忽略），以及非白名单模板的结构化拒绝。
func TestBuildSensorArgsTemplateMatrix(t *testing.T) {
	cases := []struct {
		name     string
		template string
		params   string
		duration int
		wantSub  []string
		notWant  []string
		wantErr  bool
	}{
		{
			name:     "cpu_profile 默认",
			template: "cpu_profile",
			duration: 60,
			wantSub:  []string{"-probe", "profile", "-profile-duration", "60s", "-ttl", "90s"},
		},
		{
			name:     "cpu_profile pid 过滤",
			template: "cpu_profile",
			params:   `{"pid":1234}`,
			duration: 60,
			wantSub:  []string{"-profile-pid", "1234"},
		},
		{
			name:     "cpu_profile cgroup 过滤（无 pid）",
			template: "cpu_profile",
			params:   `{"cgroup":"/kubepods/pod123"}`,
			duration: 60,
			wantSub:  []string{"-profile-cgroup", "/kubepods/pod123"},
		},
		{
			name:     "cpu_profile 采样频率白名单",
			template: "cpu_profile",
			params:   `{"sample_rate_hz":49}`,
			duration: 60,
			wantSub:  []string{"-profile-freq", "49"},
		},
		{
			name:     "cpu_profile 非法频率被忽略",
			template: "cpu_profile",
			params:   `{"sample_rate_hz":50,"pid":9}`,
			duration: 60,
			wantSub:  []string{"-profile-pid", "9"},
			notWant:  []string{"-profile-freq"},
		},
		{
			name:     "sched_offcpu 阈值参数",
			template: "sched_offcpu",
			params:   `{"offcpu_threshold_ms":250}`,
			duration: 30,
			wantSub:  []string{"-probe", "offcpu", "-offcpu-threshold", "250ms", "-ttl", "60s"},
		},
		{
			name:     "blockio_slow 慢 IO 阈值",
			template: "blockio_slow",
			params:   `{"slow_io_threshold_ms":500}`,
			duration: 30,
			wantSub:  []string{"-probe", "blockio", "-slow-io-threshold", "500ms"},
		},
		{
			name:     "net_path 映射 tcp+reclaim（重传 + 丢包点）",
			template: "net_path",
			duration: 45,
			wantSub:  []string{"-probe", "tcp,reclaim", "-ttl", "75s"},
		},
		{
			name:     "非白名单模板结构化拒绝",
			template: "arbitrary_bpf",
			duration: 60,
			wantErr:  true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			task := DiagnosisTask{
				Template: tc.template, DurationSec: tc.duration,
				Params: json.RawMessage(tc.params),
			}
			tpl := diagnosisTemplates[tc.template]
			if !tc.wantErr && tpl.Name == "" {
				t.Fatalf("template %q missing from node whitelist", tc.template)
			}
			args, err := buildSensorArgs(task, tpl, tc.duration, "", diagnosisTTLGrace)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("非白名单模板未被拒绝: %v", args)
				}
				return
			}
			if err != nil {
				t.Fatalf("buildSensorArgs: %v", err)
			}
			joined := strings.Join(args, " ")
			for _, want := range tc.wantSub {
				if !strings.Contains(joined, want) {
					t.Fatalf("args %q 缺少 %q", joined, want)
				}
			}
			for _, notWant := range tc.notWant {
				if strings.Contains(joined, notWant) {
					t.Fatalf("args %q 不应包含 %q", joined, notWant)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 拒绝路径：非白名单 / 本地策略
// ---------------------------------------------------------------------------

// TestExecuteRejectsNonWhitelistTemplate 非白名单模板 → 结构化 failed 回传，
// 且 sensor 从未被拉起（不挂载任何探针）。
func TestExecuteRejectsNonWhitelistTemplate(t *testing.T) {
	sensor := newFakeSensor(t, commonFakeSensorPrologue+"\nwhile :; do sleep 0.2 & wait $!; done\n")
	e := testExecutor(nil, sensor.bin, t.TempDir(), nil, nil)
	run := newDiagnosisRun(context.Background(), DiagnosisTask{
		TaskID: 1, Template: "shell_reboot", DurationSec: 60,
	})
	report := e.execute(run)
	if report.Status != "failed" || !strings.Contains(report.Message, "whitelist") {
		t.Fatalf("report = %+v", report)
	}
	if !report.UnloadConfirmed {
		t.Fatal("拒绝时节点从未挂载探针，unload_confirmed 应为 true")
	}
	if _, err := os.Stat(sensor.argsLog); !os.IsNotExist(err) {
		t.Fatal("非白名单模板不应启动 sensor")
	}
}

// TestExecutePolicyDeny 节点本地策略拒绝 → DENIED_BY_LOCAL_POLICY 回传，
// sensor 不启动；时长超策略上限同样拒绝。
func TestExecutePolicyDeny(t *testing.T) {
	sensor := newFakeSensor(t, commonFakeSensorPrologue+"\nwhile :; do sleep 0.2 & wait $!; done\n")
	pol := policy.New(config.PolicyConfig{
		Enable:      true,
		Version:     "v-test",
		DenyActions: []string{"diagnosis.probe"},
	}, logx.Nop())
	e := testExecutor(nil, sensor.bin, t.TempDir(), pol, nil)
	report := e.execute(newDiagnosisRun(context.Background(), DiagnosisTask{
		TaskID: 2, Template: "cpu_profile", DurationSec: 60,
	}))
	if report.Status != "failed" || !strings.HasPrefix(report.Message, "DENIED_BY_LOCAL_POLICY") {
		t.Fatalf("policy deny report = %+v", report)
	}
	if !report.UnloadConfirmed {
		t.Fatal("策略拒绝时未挂载探针，unload_confirmed 应为 true")
	}
	if _, err := os.Stat(sensor.argsLog); !os.IsNotExist(err) {
		t.Fatal("策略拒绝不应启动 sensor")
	}

	// 时长超策略上限 → 同样 DENIED_BY_LOCAL_POLICY（timeout_exceeds_max）。
	polTimeout := policy.New(config.PolicyConfig{
		Enable: true, MaxTimeoutSec: 5,
	}, logx.Nop())
	e2 := testExecutor(nil, sensor.bin, t.TempDir(), polTimeout, nil)
	report2 := e2.execute(newDiagnosisRun(context.Background(), DiagnosisTask{
		TaskID: 3, Template: "cpu_profile", DurationSec: 60,
	}))
	if report2.Status != "failed" ||
		!strings.Contains(report2.Message, "DENIED_BY_LOCAL_POLICY") ||
		!strings.Contains(report2.Message, "timeout_exceeds_max") {
		t.Fatalf("timeout deny report = %+v", report2)
	}
}

// TestExecuteSensorPolicyGateExit3 sensor 自身的 -policy-file 闸门拒绝
// （退出码 3）→ 回传带稳定的 DENIED_BY_LOCAL_POLICY 语义。
func TestExecuteSensorPolicyGateExit3(t *testing.T) {
	sensor := newFakeSensor(t, commonFakeSensorPrologue+`
printf '%s\n' '{"record":"probe.status","probe":"profile","phase":"denied","reason":"DENIED_BY_LOCAL_POLICY: action_denied: diagnosis.probe"}'
exit 3
`)
	e := testExecutor(nil, sensor.bin, t.TempDir(), nil, nil)
	report := e.execute(newDiagnosisRun(context.Background(), DiagnosisTask{
		TaskID: 4, Template: "cpu_profile", DurationSec: 60,
	}))
	if report.Status != "failed" || !strings.Contains(report.Message, "DENIED_BY_LOCAL_POLICY") {
		t.Fatalf("gate exit3 report = %+v", report)
	}
	if !report.UnloadConfirmed {
		t.Fatal("未挂载探针，unload_confirmed 应为 true")
	}
}

// ---------------------------------------------------------------------------
// duration / -ttl 接线 + 制品回传（cpu_profile 端到端）
// ---------------------------------------------------------------------------

// TestExecuteCPUProfileWiresDurationAndArtifact 是 cpu_profile 的端到端：
// -ttl = duration+grace、-profile-duration = duration、-policy-file 落盘、
// folded 火焰图经 artifact 通道回传并登记 sha256/bytes、证据结构合规。
func TestExecuteCPUProfileWiresDurationAndArtifact(t *testing.T) {
	var uploadedContent []byte
	var resultBody []byte
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/artifacts", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(8 << 20); err != nil {
			t.Errorf("parse multipart: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			t.Errorf("form file: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer file.Close()
		uploadedContent, _ = io.ReadAll(file)
		sum := sha256.Sum256(uploadedContent)
		_, _ = fmt.Fprintf(w, `{"code":0,"message":"success","data":{"artifact":{"id":7,"sha256":%q,"size":%d,"md5":""}}}`,
			hex.EncodeToString(sum[:]), len(uploadedContent))
	})
	mux.HandleFunc("/api/v1/agents/7/diagnosis-tasks/12/result", func(w http.ResponseWriter, r *http.Request) {
		resultBody, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	sensor := newFakeSensor(t, commonFakeSensorPrologue+`
printf '%s\n' '{"record":"probe.status","probe":"profile","phase":"started"}'
sleep 0.3 & wait $!
printf '%s\n' '{"record":"budget.status","phase":"reserved","probe":"profile","estimate":1024}'
printf '%s\n' '{"record":"profile.artifact","probe":"profile","artifact_ref":"profile-oncpu-1","kind":"on-cpu","freq_hz":99,"duration_s":2,"actual_duration_s":0.3,"samples":150,"lost":0,"bytes":14,"folded":"main;run 100\nmain;idle 50\n"}'
printf '%s\n' '{"record":"profile.pprof","probe":"profile","artifact_ref":"profile-pprof-1","bytes":8,"pprof":"H4sIAAAA"}'
while :; do sleep 0.2 & wait $!; done
`)
	dataDir := t.TempDir()
	appCfg := &config.Config{Policy: config.PolicyConfig{Enable: true, Version: "v-test"}}
	e := testExecutor(client, sensor.bin, dataDir, nil, appCfg)

	report := e.execute(newDiagnosisRun(context.Background(), DiagnosisTask{
		TaskID: 12, AttemptID: 1, Template: "cpu_profile", DurationSec: 2,
		Params: json.RawMessage(`{"sample_rate_hz":99}`), RiskLevel: "medium",
		RequiredCapability: "ebpf.oncpu",
	}))
	if report.Status != "succeeded" {
		t.Fatalf("report = %+v", report)
	}
	if !report.UnloadConfirmed {
		t.Fatal("结束路径应确认卸载")
	}
	if report.ActualRuntimeMs <= 0 {
		t.Fatalf("actual_runtime_ms = %d，应为正", report.ActualRuntimeMs)
	}

	// duration → -ttl / -profile-duration 接线。
	args, err := os.ReadFile(sensor.argsLog)
	if err != nil {
		t.Fatalf("read args: %v", err)
	}
	joined := string(args)
	for _, want := range []string{"-ttl 3s", "-profile-duration 2s", "-profile-freq 99"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("sensor args %q 缺少 %q", joined, want)
		}
	}
	// -policy-file 指向落盘的策略快照。
	policyPath := filepath.Join(dataDir, "diagnosis", "sensor-policy.yaml")
	if !strings.Contains(joined, policyPath) {
		t.Fatalf("sensor args %q 缺少 -policy-file %q", joined, policyPath)
	}
	snapshot, err := os.ReadFile(policyPath)
	if err != nil || !strings.Contains(string(snapshot), "enable: true") {
		t.Fatalf("policy snapshot = %q err %v", snapshot, err)
	}

	// 制品：上传内容 = folded 文本，回传登记的 sha256 与内容一致。
	wantFolded := "main;run 100\nmain;idle 50\n"
	if string(uploadedContent) != wantFolded {
		t.Fatalf("uploaded folded = %q", uploadedContent)
	}
	if report.Artifact == nil || report.Artifact.ArtifactID == 0 {
		t.Fatalf("artifact = %+v，cpu_profile 必须带制品", report.Artifact)
	}
	sum := sha256.Sum256(uploadedContent)
	if report.Artifact.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("artifact sha256 = %s want %s", report.Artifact.SHA256, hex.EncodeToString(sum[:]))
	}
	if report.Artifact.Bytes != int64(len(uploadedContent)) {
		t.Fatalf("artifact bytes = %d want %d", report.Artifact.Bytes, len(uploadedContent))
	}

	// 证据：结构化、带 top_stacks、内联字节 ≤ 256KiB。
	var evidence map[string]any
	if err := json.Unmarshal(report.Evidence, &evidence); err != nil {
		t.Fatalf("evidence not JSON: %v (%s)", err, report.Evidence)
	}
	if evidence["template"] != "cpu_profile" {
		t.Fatalf("evidence template = %v", evidence["template"])
	}
	if len(report.Evidence) > maxEvidenceBytes {
		t.Fatalf("evidence %d bytes > cap %d", len(report.Evidence), maxEvidenceBytes)
	}
	stacks, _ := evidence["top_stacks"].([]any)
	if len(stacks) != 2 {
		t.Fatalf("top_stacks = %v", evidence["top_stacks"])
	}

	// 回传载荷形态（manage-service reportAgentDiagnosisTask 契约）：走直传
	// 路径投递一次，断言服务端收到的 JSON。
	if err := deliverDiagnosisReport(context.Background(), nil, client, 7, 12,
		report, logx.Nop()); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(resultBody, &payload); err != nil {
		t.Fatalf("result body: %v (%s)", err, resultBody)
	}
	for _, key := range []string{"status", "message", "actual_runtime_ms",
		"unload_confirmed", "evidence", "artifact"} {
		if _, ok := payload[key]; !ok {
			t.Fatalf("回传缺少契约字段 %q: %s", key, resultBody)
		}
	}
	// 未注入 attempt/fencing（控制面当前不消费；由 Outbox 路径补）。
	if _, ok := payload["attempt"]; ok {
		t.Fatalf("直传路径不应带 attempt: %s", resultBody)
	}
	var artifactFields map[string]json.RawMessage
	if err := json.Unmarshal(payload["artifact"], &artifactFields); err != nil {
		t.Fatalf("artifact 字段: %v", err)
	}
	for _, key := range []string{"artifact_id", "sha256", "bytes"} {
		if _, ok := artifactFields[key]; !ok {
			t.Fatalf("artifact 缺少 %q: %s", key, payload["artifact"])
		}
	}
	var status string
	_ = json.Unmarshal(payload["status"], &status)
	if status != "succeeded" {
		t.Fatalf("status = %q", status)
	}
}

// ---------------------------------------------------------------------------
// 证据字节上限
// ---------------------------------------------------------------------------

// TestCapEvidenceEnforcesInlineLimit 超限证据客户端侧裁剪到 256KiB 内。
func TestCapEvidenceEnforcesInlineLimit(t *testing.T) {
	big := make([]map[string]any, 0, 4000)
	for i := 0; i < 4000; i++ {
		big = append(big, map[string]any{
			"schema": "bpf-event/v1", "kind": "blockio.latency",
			"observed_at": "2026-12-14T00:00:00Z", "value": i,
			"unit": "nanoseconds", "source": "manage-agent/ebpf-sensor",
			"resource_id": "node-01", "padding": strings.Repeat("x", 100),
		})
	}
	raw, err := json.Marshal(map[string]any{"template": "blockio_slow", "events": big})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if len(raw) <= maxEvidenceBytes {
		t.Fatalf("测试前提不成立: %d <= %d", len(raw), maxEvidenceBytes)
	}
	capped, trimmed := capEvidence(raw, maxEvidenceBytes)
	if !trimmed {
		t.Fatal("超限证据未被裁剪")
	}
	if len(capped) > maxEvidenceBytes {
		t.Fatalf("裁剪后 %d 字节仍超上限 %d", len(capped), maxEvidenceBytes)
	}
	var payload map[string]any
	if err := json.Unmarshal(capped, &payload); err != nil {
		t.Fatalf("裁剪结果非 JSON: %v", err)
	}
	if payload["truncated"] != true {
		t.Fatalf("裁剪结果缺少 truncated 标记: %s", capped)
	}
	// 未超限的证据原样返回。
	small := json.RawMessage(`{"template":"cpu_profile"}`)
	out, trimmed := capEvidence(small, maxEvidenceBytes)
	if trimmed || string(out) != string(small) {
		t.Fatalf("未超限证据被改动: %s", out)
	}
}

// TestExecuteBlockioEvidenceWithinCap 端到端：海量契约事件的证据被客户端
// 裁剪到内联上限内（而不是发出去被控制面 4xx 拒绝）。
func TestExecuteBlockioEvidenceWithinCap(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/diagnosis-tasks/21/result", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	sensor := newFakeSensor(t, commonFakeSensorPrologue+`
printf '%s\n' '{"record":"probe.status","probe":"blockio","phase":"started"}'
i=0
while [ $i -lt 3000 ]; do
  printf '%s\n' '{"schema":"bpf-event/v1","kind":"blockio.latency","observed_at":"2026-12-14T00:00:00Z","value":12345,"unit":"nanoseconds","source":"manage-agent/ebpf-sensor","resource_id":"node-01","labels":{"device":"sda"}}'
  i=$((i+1))
done
printf '%s\n' '{"record":"histogram","artifact_ref":"h1","kind":"blockio.latency","observed_at":"2026-12-14T00:00:00Z","histogram":{"buckets":[{"le":10,"count":1}]}}'
printf '%s\n' '{"record":"blockio.slow","device":"sda","latency_ms":250}'
while :; do sleep 0.2 & wait $!; done
`)
	e := testExecutor(client, sensor.bin, t.TempDir(), nil, nil)
	report := e.execute(newDiagnosisRun(context.Background(), DiagnosisTask{
		TaskID: 21, Template: "blockio_slow", DurationSec: 1,
	}))
	if report.Status != "succeeded" {
		t.Fatalf("report = %+v", report)
	}
	if len(report.Evidence) > maxEvidenceBytes {
		t.Fatalf("evidence %d bytes > cap %d", len(report.Evidence), maxEvidenceBytes)
	}
	var payload map[string]any
	if err := json.Unmarshal(report.Evidence, &payload); err != nil {
		t.Fatalf("evidence: %v", err)
	}
	if payload["truncated"] != true {
		t.Fatalf("超限证据应带 truncated 标记: %s", report.Evidence)
	}
}

// ---------------------------------------------------------------------------
// 取消 → 卸载确认
// ---------------------------------------------------------------------------

// TestExecuteCancelStopsSensorAndConfirmsUnload 取消/卸载指令 → SIGTERM
// 假 sensor → 进程消失（signal 0 复核）→ probe_unload 回传带
// unload_confirmed 与实际运行时长。
func TestExecuteCancelStopsSensorAndConfirmsUnload(t *testing.T) {
	sensor := newFakeSensor(t, commonFakeSensorPrologue+`
printf '%s\n' '{"record":"probe.status","probe":"offcpu","phase":"started"}'
printf '%s\n' '{"record":"offcpu.stacks","artifact_ref":"s1","stacks":[{"pid":1,"comm":"stub","wait_class":"D","count":9,"total_ns":100,"max_ns":50,"stack":"a;b"}],"folded":"stub;a 9"}'
while :; do sleep 0.2 & wait $!; done
`)
	e := testExecutor(nil, sensor.bin, t.TempDir(), nil, nil)
	run := newDiagnosisRun(context.Background(), DiagnosisTask{
		TaskID: 33, Template: "sched_offcpu", DurationSec: 300,
	})
	reports := make(chan DiagnosisReport, 1)
	go func() { reports <- e.execute(run) }()

	pid := waitFakeSensorStarted(t, sensor)
	// 等探针真正「挂载」（started 记录落盘）再取消。
	waitForDiagnosis(t, 5*time.Second, "probe started", func() bool {
		data, err := os.ReadFile(sensor.argsLog)
		return err == nil && len(data) > 0
	})

	run.requestStop()
	var report DiagnosisReport
	select {
	case report = <-reports:
	case <-time.After(20 * time.Second):
		t.Fatal("execute 未在取消后收敛")
	}
	if report.Status != "probe_unload" {
		t.Fatalf("status = %q，取消应为 probe_unload", report.Status)
	}
	if !report.UnloadConfirmed {
		t.Fatal("进程已退出应确认卸载")
	}
	if report.ActualRuntimeMs <= 0 {
		t.Fatalf("actual_runtime_ms = %d，应记录实际运行时长", report.ActualRuntimeMs)
	}
	// 进程检查：signal 0 确认无残留。
	waitForDiagnosis(t, 5*time.Second, "sensor process gone", func() bool {
		return syscall.Kill(pid, 0) != nil
	})
}

// TestExecuteStoppedBeforeStartConfirmsUnload 卸载指令先于执行到达：
// 从未挂载 → 直接 probe_unload 确认，sensor 不启动。
func TestExecuteStoppedBeforeStartConfirmsUnload(t *testing.T) {
	sensor := newFakeSensor(t, commonFakeSensorPrologue+"\nwhile :; do sleep 0.2 & wait $!; done\n")
	e := testExecutor(nil, sensor.bin, t.TempDir(), nil, nil)
	run := newDiagnosisRun(context.Background(), DiagnosisTask{
		TaskID: 34, Template: "cpu_profile", DurationSec: 60,
	})
	run.requestStop()
	report := e.execute(run)
	if report.Status != "probe_unload" || !report.UnloadConfirmed {
		t.Fatalf("report = %+v", report)
	}
	if _, err := os.Stat(sensor.argsLog); !os.IsNotExist(err) {
		t.Fatal("停止先于执行时不应启动 sensor")
	}
}

// ---------------------------------------------------------------------------
// 探针降级（能力不足）诚实 failed
// ---------------------------------------------------------------------------

// TestExecuteNoProbeStartedFails 所有探针被降级/跳过（sensor 退出码 0 但
// 无 started）→ 诚实 failed 并带结构化原因，不臆造成功。
func TestExecuteNoProbeStartedFails(t *testing.T) {
	sensor := newFakeSensor(t, `
printf '%s\n' '{"record":"probe.status","probe":"offcpu","phase":"skipped","reason":"kernel lacks BTF"}'
exit 0
`)
	e := testExecutor(nil, sensor.bin, t.TempDir(), nil, nil)
	report := e.execute(newDiagnosisRun(context.Background(), DiagnosisTask{
		TaskID: 41, Template: "sched_offcpu", DurationSec: 1,
	}))
	if report.Status != "failed" {
		t.Fatalf("report = %+v", report)
	}
	if !strings.Contains(report.Message, "no probe started") ||
		!strings.Contains(report.Message, "kernel lacks BTF") {
		t.Fatalf("message = %q", report.Message)
	}
	if !report.UnloadConfirmed {
		t.Fatal("探针从未挂载，unload_confirmed 应为 true")
	}
}

// TestExecuteMissingSensorBinaryFails 缺 sensor 二进制 → 结构化 failed。
func TestExecuteMissingSensorBinaryFails(t *testing.T) {
	e := testExecutor(nil, filepath.Join(t.TempDir(), "no-such-sensor"),
		t.TempDir(), nil, nil)
	report := e.execute(newDiagnosisRun(context.Background(), DiagnosisTask{
		TaskID: 42, Template: "cpu_profile", DurationSec: 1,
	}))
	if report.Status != "failed" || !strings.Contains(report.Message, "sensor unavailable") {
		t.Fatalf("report = %+v", report)
	}
}

// ---------------------------------------------------------------------------
// 客户端 pull 解析
// ---------------------------------------------------------------------------

// TestDiagnosisClientPullAndReport 拉取响应（list + unload_directives）与
// 回传请求形态。
func TestDiagnosisClientPullAndReport(t *testing.T) {
	var reported DiagnosisReport
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/diagnosis-tasks", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Agent-Token") != "agent-token" {
			t.Errorf("missing agent token")
		}
		if r.URL.Query().Get("limit") != "5" {
			t.Errorf("limit = %q", r.URL.Query().Get("limit"))
		}
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{
			"list":[{"task_id":12,"attempt_id":1,"template":"cpu_profile",
				"params":{"pid":1234},"duration_sec":60,"risk_level":"medium",
				"required_capability":"ebpf.oncpu"}],
			"unload_directives":[{"task_id":9,"template":"sched_offcpu","reason":"lease_expired"}]}}`))
	})
	mux.HandleFunc("/api/v1/agents/7/diagnosis-tasks/12/result", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&reported)
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL, AgentToken: "agent-token"})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	ctx := context.Background()
	pull, err := client.DiagnosisTasks(ctx, 7, 5)
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if len(pull.List) != 1 || pull.List[0].TaskID != 12 ||
		pull.List[0].Template != "cpu_profile" || pull.List[0].AttemptID != 1 ||
		pull.List[0].DurationSec != 60 || pull.List[0].RequiredCapability != "ebpf.oncpu" {
		t.Fatalf("pull.List = %+v", pull.List)
	}
	if len(pull.Unloads) != 1 || pull.Unloads[0].TaskID != 9 ||
		pull.Unloads[0].Reason != "lease_expired" {
		t.Fatalf("pull.Unloads = %+v", pull.Unloads)
	}
	if err := client.ReportDiagnosis(ctx, 7, 12, DiagnosisReport{
		Status: "succeeded", Message: "采样完成", ActualRuntimeMs: 60112,
		UnloadConfirmed: true,
		Artifact:        &DiagnosisArtifact{ArtifactID: 7, SHA256: "abc", Bytes: 123},
	}); err != nil {
		t.Fatalf("report: %v", err)
	}
	if reported.Status != "succeeded" || reported.ActualRuntimeMs != 60112 ||
		!reported.UnloadConfirmed || reported.Artifact == nil ||
		reported.Artifact.ArtifactID != 7 || reported.Artifact.SHA256 != "abc" {
		t.Fatalf("reported = %+v", reported)
	}
}
