package taskrunner

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/policy"
)

// memReporter 内存 Reporter 实现，按 task_id 收集 Report。并发安全。
type memReporter struct {
	mu      sync.Mutex
	reports map[string][]Report
}

func newMemReporter() *memReporter {
	return &memReporter{reports: map[string][]Report{}}
}

func (m *memReporter) ReportTaskStatus(_ context.Context, taskID string,
	_ uint64, rpt Report) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reports[taskID] = append(m.reports[taskID], rpt)
	return nil
}

func (m *memReporter) last(taskID string) Report {
	m.mu.Lock()
	defer m.mu.Unlock()
	rs := m.reports[taskID]
	if len(rs) == 0 {
		return Report{}
	}
	return rs[len(rs)-1]
}

// writeRunSh 在 workDir 中落盘可执行的 run.sh。
func writeRunSh(t *testing.T, workDir, content string) {
	t.Helper()
	if err := os.MkdirAll(workDir, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	p := filepath.Join(workDir, "run.sh")
	if err := os.WriteFile(p, []byte(content), 0755); err != nil {
		t.Fatalf("write run.sh: %v", err)
	}
}

// computeMD5 等价于 hex(md5(data))；测试辅助。
func computeMD5(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

// bytesRepeated 返回 n 个 c 组成的字节数组；辅助 output 阈值测试。
func bytesRepeated(c byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = c
	}
	return b
}

// TestRunShell_HappyPath 验证 exit_code=0、stdout 捕获、started/ended 合理。
func TestRunShell_HappyPath(t *testing.T) {
	workDir := t.TempDir()
	writeRunSh(t, workDir, "#!/bin/sh\necho hello\n")

	res, err := runShell(context.Background(), workDir, "", 5*time.Second)
	if err != nil {
		t.Fatalf("runShell: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit_code = %d, want 0", res.ExitCode)
	}
	if !strings.Contains(string(res.Output), "hello") {
		t.Fatalf("output missing hello: %q", res.Output)
	}
	if res.TimedOut || res.Canceled {
		t.Fatal("should not be timed out/canceled")
	}
	if res.EndedAt < res.StartedAt {
		t.Fatal("ended_at < started_at")
	}
}

// TestRunShell_NonzeroExit 验证非零 exit_code 被正确提取。
func TestRunShell_NonzeroExit(t *testing.T) {
	workDir := t.TempDir()
	writeRunSh(t, workDir, "#!/bin/sh\nexit 42\n")

	res, err := runShell(context.Background(), workDir, "", 5*time.Second)
	if err != nil {
		t.Fatalf("runShell: %v", err)
	}
	if res.ExitCode != 42 {
		t.Fatalf("exit_code = %d, want 42", res.ExitCode)
	}
}

// TestRunShell_MissingRunSh 验证 run.sh 缺失时的 127 + "run.sh not found"。
func TestRunShell_MissingRunSh(t *testing.T) {
	workDir := t.TempDir() // 空目录，无 run.sh

	res, err := runShell(context.Background(), workDir, "", 5*time.Second)
	if err != nil {
		t.Fatalf("runShell: %v", err)
	}
	if res.ExitCode != 127 {
		t.Fatalf("exit_code = %d, want 127", res.ExitCode)
	}
	if string(res.Output) != "run.sh not found" {
		t.Fatalf("output = %q, want \"run.sh not found\"", res.Output)
	}
}

// TestRunShell_Timeout 验证 sleep 100 在 200ms 内被 SIGTERM 终止。
func TestRunShell_Timeout(t *testing.T) {
	workDir := t.TempDir()
	writeRunSh(t, workDir, "#!/bin/sh\nsleep 100\n")

	t0 := time.Now()
	res, err := runShell(context.Background(), workDir, "",
		200*time.Millisecond)
	elapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("runShell: %v", err)
	}
	if !res.TimedOut {
		t.Fatalf("expected TimedOut=true, got %+v", res)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("timeout too slow: %v", elapsed)
	}
}

// TestRunShell_BashSyntax 验证 run.sh 按 bash 语法执行：控制面下发的运维脚本
// 普遍使用 [[ ]]、数组等 bash 特性，而 Ubuntu / Debian 的 /bin/sh 是 dash。
func TestRunShell_BashSyntax(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available; interpreter falls back to sh")
	}
	workDir := t.TempDir()
	// [[ ]] 与数组都是 dash 不支持的语法，交给 sh 执行会以非 0 退出
	writeRunSh(t, workDir, "#!/bin/sh\nparts=(a b)\nif [[ $1 == payload* ]]; then echo \"bash-ok:${parts[1]}\"; fi\n")

	res, err := runShell(context.Background(), workDir, "payload-1", 5*time.Second)
	if err != nil {
		t.Fatalf("runShell: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit_code = %d, want 0; output: %q", res.ExitCode, res.Output)
	}
	if !strings.Contains(string(res.Output), "bash-ok:b") {
		t.Fatalf("expected bash syntax to be evaluated, got %q", res.Output)
	}
}

// TestScriptInterpreter_FallsBackToSh 验证系统没有 bash 时退回 sh。
func TestScriptInterpreter_FallsBackToSh(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if got := scriptInterpreter(); got != "sh" {
		t.Fatalf("scriptInterpreter() = %q, want sh", got)
	}
}

// TestRunShell_DecodeArgs 验证 args_b64 以"原值整体"形式作为 $1 透传给
// run.sh（不解码、不切分）。这与业务 run.sh 的现有约定一致——脚本内部
// 自行 `base64 -d "$1"` 取 payload。空 args_b64 时不附带位置参数。
func TestRunShell_DecodeArgs(t *testing.T) {
	workDir := t.TempDir()
	// 脚本回显 $1，并断言 $2 为空（确认未被切分成多个参数）。
	writeRunSh(t, workDir, "#!/bin/sh\necho \"first=$1\"\necho \"second=[$2]\"\n")

	payload := []byte("--install --region=gz")
	args := base64.StdEncoding.EncodeToString(payload)
	res, err := runShell(context.Background(), workDir, args, 5*time.Second)
	if err != nil {
		t.Fatalf("runShell: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit_code = %d, want 0", res.ExitCode)
	}
	// $1 应当是原始 base64 字符串本身。
	if !strings.Contains(string(res.Output), "first="+args) {
		t.Fatalf("expected $1 to be raw base64 %q, got %q", args, res.Output)
	}
	// $2 必须为空，证明 args_b64 没有被空白切分。
	if !strings.Contains(string(res.Output), "second=[]") {
		t.Fatalf("expected $2 to be empty, got %q", res.Output)
	}
}

// TestRunShell_DecodeArgs_Empty 验证 args_b64 为空时不向 run.sh 传递
// 任何位置参数（$1 应为空），与"透传语义、空串等价于无参数"一致。
func TestRunShell_DecodeArgs_Empty(t *testing.T) {
	workDir := t.TempDir()
	writeRunSh(t, workDir, "#!/bin/sh\necho \"first=[$1]\"\n")

	res, err := runShell(context.Background(), workDir, "", 5*time.Second)
	if err != nil {
		t.Fatalf("runShell: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit_code = %d, want 0", res.ExitCode)
	}
	if !strings.Contains(string(res.Output), "first=[]") {
		t.Fatalf("expected $1 to be empty, got %q", res.Output)
	}
}

// TestRunner_Execute_HappyPath 串联 download-stub + unpack + exec + report。
func TestRunner_Execute_HappyPath(t *testing.T) {
	reporter := newMemReporter()
	archive := buildTarGz(t, map[string]string{
		"run.sh": "#!/bin/sh\necho go-runner\n",
	})
	md5val := computeMD5(archive)

	dl := func(_ context.Context, _ string, _ string, w io.Writer) error {
		_, err := w.Write(archive)
		return err
	}
	r, err := NewRunner(Config{
		AgentID:  123,
		TasksDir: t.TempDir(),
		Download: dl,
		Reporter: reporter,
	}, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	taskID := "t-happy"
	if err := r.Execute(context.Background(), taskID,
		RunArtifactAction{ArtifactMD5: md5val, TimeoutS: 5}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	got := reporter.last(taskID)
	if got.Status != StatusSuccess {
		t.Fatalf("status = %q, want SUCCESS; rpt=%+v", got.Status, got)
	}
	if got.ExitCode != 0 {
		t.Fatalf("exit_code = %d, want 0", got.ExitCode)
	}
	if !strings.Contains(got.OutputPreview, "go-runner") {
		t.Fatalf("output_preview = %q", got.OutputPreview)
	}
}

// TestRunner_Execute_MD5Mismatch 验证 MD5 校验失败时的错误码分支。
func TestRunner_Execute_MD5Mismatch(t *testing.T) {
	reporter := newMemReporter()
	archive := buildTarGz(t, map[string]string{"run.sh": "#!/bin/sh\n"})
	dl := func(_ context.Context, _ string, _ string, w io.Writer) error {
		_, err := w.Write(archive)
		return err
	}

	r, err := NewRunner(Config{
		AgentID:  1,
		TasksDir: t.TempDir(),
		Download: dl,
		Reporter: reporter,
	}, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	_ = r.Execute(context.Background(), "t-md5",
		RunArtifactAction{ArtifactMD5: "deadbeef0000"})

	got := reporter.last("t-md5")
	if got.Status != StatusFailed || got.ErrorCode != ErrMD5Mismatch {
		t.Fatalf("expected FAILED/E_MD5_MISMATCH, got %+v", got)
	}
}

// TestRunner_Execute_NoRunSh 验证 tar 中没有 run.sh 时的 E_EXEC_NONZERO + 127。
func TestRunner_Execute_NoRunSh(t *testing.T) {
	reporter := newMemReporter()
	archive := buildTarGz(t, map[string]string{"readme.txt": "no run.sh here"})
	md5val := computeMD5(archive)
	dl := func(_ context.Context, _ string, _ string, w io.Writer) error {
		_, err := w.Write(archive)
		return err
	}
	r, err := NewRunner(Config{
		AgentID:  1,
		TasksDir: t.TempDir(),
		Download: dl,
		Reporter: reporter,
	}, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	_ = r.Execute(context.Background(), "t-nosh",
		RunArtifactAction{ArtifactMD5: md5val, TimeoutS: 5})

	got := reporter.last("t-nosh")
	if got.Status != StatusFailed {
		t.Fatalf("status = %q, want FAILED", got.Status)
	}
	if got.ErrorCode != ErrExecNonzero {
		t.Fatalf("error_code = %q, want %q", got.ErrorCode, ErrExecNonzero)
	}
	if got.ExitCode != 127 {
		t.Fatalf("exit_code = %d, want 127", got.ExitCode)
	}
	if got.ErrorMessage != "run.sh not found" {
		t.Fatalf("error_message = %q", got.ErrorMessage)
	}
}

// TestApplyOutput_AboveThreshold 验证 >64KB 时的 preview+truncated 切片。
func TestApplyOutput_AboveThreshold(t *testing.T) {
	output := bytesRepeated('x', OutputInlineLimit+1)
	var rpt Report
	applyOutput(&rpt, output)
	if len(rpt.OutputPreview) != OutputPreviewLimit {
		t.Fatalf("preview len = %d, want %d",
			len(rpt.OutputPreview), OutputPreviewLimit)
	}
	if !rpt.OutputTruncated {
		t.Fatal("expected truncated=true")
	}
}

// TestApplyOutput_Inline 验证 <=64KB 时 preview 保留全量且不标 truncated。
func TestApplyOutput_Inline(t *testing.T) {
	output := []byte("short stuff")
	var rpt Report
	applyOutput(&rpt, output)
	if rpt.OutputPreview != "short stuff" {
		t.Fatalf("preview = %q", rpt.OutputPreview)
	}
	if rpt.OutputTruncated {
		t.Fatal("should not be truncated")
	}
}

// TestApplyOutput_Boundaries 以 table-driven 方式覆盖 applyOutput 的
// output 大小处理边界：63KB / 64KB / 64KB+1 / 200KB 四档各一条用例，
// 防止 off-by-one（即 `<` vs `<=`）悄悄漂走。
func TestApplyOutput_Boundaries(t *testing.T) {
	cases := []struct {
		name           string
		size           int
		wantPreviewLen int
		wantTruncated  bool
	}{
		{"63KB_inline", OutputInlineLimit - 1024, OutputInlineLimit - 1024, false},
		{"64KB_exact_inline", OutputInlineLimit, OutputInlineLimit, false},
		{"64KB_plus_1B_truncated", OutputInlineLimit + 1, OutputPreviewLimit, true},
		{"200KB_truncated", 200 * 1024, OutputPreviewLimit, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			output := bytesRepeated('a', c.size)
			// 在首部打一个 marker，用于验证 preview 取的是"头 4KB"
			// 而不是尾部；这对 truncated 场景尤为重要。
			if c.size >= 16 {
				copy(output, []byte("HEADER_MARKER_01"))
			}
			var rpt Report
			applyOutput(&rpt, output)

			if len(rpt.OutputPreview) != c.wantPreviewLen {
				t.Fatalf("preview len = %d, want %d",
					len(rpt.OutputPreview), c.wantPreviewLen)
			}
			if rpt.OutputTruncated != c.wantTruncated {
				t.Fatalf("truncated = %v, want %v",
					rpt.OutputTruncated, c.wantTruncated)
			}
			// 无论是否截断，preview 的首部必须是原始 output 的首部。
			if c.size >= 16 && !strings.HasPrefix(rpt.OutputPreview, "HEADER_MARKER_01") {
				t.Fatalf("preview should start with HEADER_MARKER_01, got %q",
					rpt.OutputPreview[:min(32, len(rpt.OutputPreview))])
			}
		})
	}
}

// TestApplyOutput_NoUploader_FallbackToPreview 验证：在 agent 尚未接入
// CAS 上传管线（即 OutputUploader 钩子为 nil，这是当前 change 的现状）的
// 情况下，超阈值 output 必须降级为 "preview 4KB + truncated=true + 无
// output_ref"。这条用例钉死两件事：
//  1. agent 不会因缺 CAS 客户端而报错或阻塞 report 上报；
//  2. DTO 的 output_ref 保持空串，让 facade 层走"仅 preview"渲染分支，
//     与 api/internal/handler/ops_tasks.go 的 targetRecordToPB 约定一致。
//
// 待 W1（CAS 上传 adapter）落地后，会新增一条对称用例：注入 uploader
// 成功 → rpt.OutputRef 非空；注入 uploader 返回 err → 仍然走本路径。
func TestApplyOutput_NoUploader_FallbackToPreview(t *testing.T) {
	output := bytesRepeated('z', 128*1024) // 128KB，超阈值
	var rpt Report
	applyOutput(&rpt, output)

	if len(rpt.OutputPreview) != OutputPreviewLimit {
		t.Fatalf("preview len = %d, want %d",
			len(rpt.OutputPreview), OutputPreviewLimit)
	}
	if !rpt.OutputTruncated {
		t.Fatal("expected truncated=true")
	}
	if rpt.OutputRef != "" {
		t.Fatalf("output_ref should be empty without uploader, got %q",
			rpt.OutputRef)
	}
}

// TestValidErrorCodes_NoDup 轻量兜底：ValidErrorCodes 不应有重复项。
func TestValidErrorCodes_NoDup(t *testing.T) {
	codes := ValidErrorCodes()
	seen := map[string]bool{}
	for _, c := range codes {
		if seen[c] {
			t.Fatalf("duplicate %q", c)
		}
		seen[c] = true
	}
}

// TestExecutePolicyDeniedTimeout 验证节点本地策略拒绝超限时，任务以
// DENIED / E_POLICY_DENIED 终态回执，与 FAILED 区分，且制品未下载（issue #29）。
func TestExecutePolicyDeniedTimeout(t *testing.T) {
	reporter := newMemReporter()
	pol := policy.New(config.PolicyConfig{Enable: true, MaxTimeoutSec: 60}, logx.Nop())
	dl := func(_ context.Context, _ string, _ string, w io.Writer) error {
		t.Fatal("download must not run when policy denies the task")
		return errors.New("unreachable")
	}
	r, err := NewRunner(Config{
		AgentID:  123,
		TasksDir: t.TempDir(),
		Download: dl,
		Reporter: reporter,
		Policy:   pol,
	}, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	execErr := r.Execute(context.Background(), "t-policy",
		RunArtifactAction{ArtifactMD5: "d41d8cd98f00b204e9800998ecf8427e", TimeoutS: 3600})
	if execErr == nil {
		t.Fatal("Execute must return error on policy denial")
	}
	rpt := reporter.last("t-policy")
	if rpt.Status != StatusDenied || rpt.ErrorCode != ErrPolicyDenied {
		t.Fatalf("report = %+v, want %s/%s", rpt, StatusDenied, ErrPolicyDenied)
	}
	if !strings.Contains(rpt.ErrorMessage, "DENIED_BY_LOCAL_POLICY") {
		t.Fatalf("error_message = %q", rpt.ErrorMessage)
	}
}

// TestExecutePolicyNilKeepsOldBehavior 确认未接线策略时行为不变。
func TestExecutePolicyNilKeepsOldBehavior(t *testing.T) {
	reporter := newMemReporter()
	r, err := NewRunner(Config{
		AgentID:  123,
		TasksDir: t.TempDir(),
		Download: func(_ context.Context, _ string, _ string, _ io.Writer) error {
			return errors.New("download boom")
		},
		Reporter: reporter,
	}, nil)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	_ = r.Execute(context.Background(), "t-nopol",
		RunArtifactAction{ArtifactMD5: "d41d8cd98f00b204e9800998ecf8427e"})
	rpt := reporter.last("t-nopol")
	if rpt.Status != StatusFailed || rpt.ErrorCode != ErrDownload {
		t.Fatalf("report = %+v, want FAILED/E_DOWNLOAD", rpt)
	}
}

// TestApplyOutput_UTF8Boundary 输出预览截断不能切坏多字节 UTF-8 字符。
func TestApplyOutput_UTF8Boundary(t *testing.T) {
	output := []byte(strings.Repeat("中", OutputInlineLimit/3+100))
	var rpt Report
	applyOutput(&rpt, output)
	if !rpt.OutputTruncated {
		t.Fatal("expected truncated=true")
	}
	if !utf8.ValidString(rpt.OutputPreview) {
		t.Fatalf("output preview is not valid UTF-8 (len=%d)", len(rpt.OutputPreview))
	}
	if len(rpt.OutputPreview) > OutputPreviewLimit {
		t.Fatalf("preview len = %d, exceeds limit %d", len(rpt.OutputPreview), OutputPreviewLimit)
	}
	if !strings.HasPrefix(rpt.OutputPreview, "中") {
		t.Fatalf("preview lost leading rune")
	}
}
