package taskrunner

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oekit/logx"
	"github.com/oekit/pkg/stringx"

	"github.com/tuxbuddy/manage-agent/internal/policy"
)

// DownloadFunc 是 runner 所需的"拉取 artifact 字节流"抽象。生产环境
// 实现在 cmd/manage-agent/main.go 把 upgrade.ArtifactClient.DownloadChunks
// 适配进来（见该处装配点的 adapter）。
type DownloadFunc func(ctx context.Context, md5, artifactID string, w io.Writer) error

// Config 汇总 Runner 在运行时所需的依赖与参数。
type Config struct {
	AgentID    uint64
	TasksDir   string
	Download   DownloadFunc
	Reporter   Reporter
	WorkDirTTL time.Duration
	// Policy 是节点本地策略引擎（manage-agent#29）；nil = 不裁决。
	// run_artifact 在下载/解压/执行前先过超时上限裁决。
	Policy *policy.Engine
}

// Runner 封装 run_artifact 四步线性流程。
type Runner struct {
	cfg Config
	log logx.Logger
}

// NewRunner 构造生产 Runner。
func NewRunner(cfg Config, log logx.Logger) (*Runner, error) {
	if cfg.Download == nil {
		return nil, errors.New("taskrunner: Download is required")
	}
	if cfg.Reporter == nil {
		return nil, errors.New("taskrunner: Reporter is required")
	}
	if cfg.TasksDir == "" {
		cfg.TasksDir = "/var/lib/manage-agent/tasks"
	}
	if cfg.WorkDirTTL <= 0 {
		cfg.WorkDirTTL = 24 * time.Hour
	}
	if log == nil {
		log = logx.Nop()
	}
	return &Runner{cfg: cfg, log: log}, nil
}

// Execute 运行一次完整的 run_artifact 生命周期。
func (r *Runner) Execute(ctx context.Context, taskID string, act RunArtifactAction) error {
	if taskID == "" {
		return errors.New("taskrunner: empty task_id")
	}
	if act.ArtifactMD5 == "" {
		return r.fail(ctx, taskID, ErrDownload, "artifact_md5 is required", 0, nil)
	}
	// 节点本地策略（manage-agent#29）：在下载/解压/执行之前先裁决超时上限。
	// 拒绝以 DENIED / E_POLICY_DENIED 终态回执，与 FAILED 区分。
	if d := r.cfg.Policy.CheckTimeout(execRequestedTimeout(act.TimeoutS)); !d.Allowed {
		r.log.Warn("run_artifact denied by local policy",
			"task_id", taskID, "reason", d.Reason)
		return r.fail(ctx, taskID, ErrPolicyDenied, d.Message(), 0, nil)
	}

	taskRoot := filepath.Join(r.cfg.TasksDir, sanitizeTaskID(taskID))
	workDir := filepath.Join(taskRoot, "work")
	archivePath := filepath.Join(taskRoot, "artifact.tar.gz")

	if err := os.MkdirAll(workDir, 0755); err != nil {
		return r.fail(ctx, taskID, ErrUnpack, "mkdir workdir: "+err.Error(), 0, nil)
	}

	// 1. filepull
	if err := r.download(ctx, act.ArtifactMD5, archivePath); err != nil {
		if ctxCanceled(ctx) {
			return r.fail(ctx, taskID, ErrCanceled, "canceled during filepull", 0, nil)
		}
		return r.fail(ctx, taskID, ErrDownload, err.Error(), 0, nil)
	}
	got, err := md5File(archivePath)
	if err != nil {
		return r.fail(ctx, taskID, ErrDownload, "md5 compute: "+err.Error(), 0, nil)
	}
	if !strings.EqualFold(got, act.ArtifactMD5) {
		return r.fail(ctx, taskID, ErrMD5Mismatch,
			fmt.Sprintf("md5 mismatch: expected=%s got=%s", act.ArtifactMD5, got),
			0, nil)
	}

	// 2. unpack（自动检测 tar.gz 或 zip）
	if err := unpackAuto(archivePath, workDir); err != nil {
		_ = os.RemoveAll(workDir)
		return r.fail(ctx, taskID, ErrUnpack, err.Error(), 0, nil)
	}

	// 3. exec
	timeout := time.Duration(act.TimeoutS) * time.Second
	res, err := runShell(ctx, workDir, act.ArgsB64, timeout)
	if err != nil {
		return r.fail(ctx, taskID, ErrExecNonzero, "exec: "+err.Error(), 0, nil)
	}

	// 4. report
	return r.reportFromExec(ctx, taskID, res)
}

func (r *Runner) download(ctx context.Context, artifactMD5, archivePath string) error {
	// 5.2 filepull 带退避重试：网络抖动会让首次下载失败，重试两次
	// （共 3 次）基本足以规避瞬时故障。注意每次重试都要重新打开文件
	// 句柄并 truncate，否则残留字节会让 MD5 对不上。
	return retryWithBackoff(ctx, defaultFilepullBackoff,
		func(ctx context.Context, attempt int) error {
			f, err := os.OpenFile(archivePath,
				os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
			if err != nil {
				return fmt.Errorf("create archive: %w", err)
			}
			err = r.cfg.Download(ctx, artifactMD5, "", f)
			// 关闭独立于 err，close 错误次要；优先保留 Download 的原因。
			closeErr := f.Close()
			if err != nil {
				return err
			}
			if closeErr != nil {
				return fmt.Errorf("close archive: %w", closeErr)
			}
			return nil
		})
}

// reportFromExec 根据 execResult 组装最终 Report 并回传。
func (r *Runner) reportFromExec(ctx context.Context, taskID string, res *execResult) error {
	rpt := Report{
		ExitCode:  res.ExitCode,
		StartedAt: res.StartedAt,
		EndedAt:   res.EndedAt,
	}
	applyOutput(&rpt, res.Output)

	switch {
	case res.Canceled:
		rpt.Status = StatusCanceled
		rpt.ErrorCode = ErrCanceled
		rpt.ErrorMessage = "canceled during exec"
	case res.TimedOut:
		rpt.Status = StatusFailed
		rpt.ErrorCode = ErrTimeout
		rpt.ErrorMessage = "exec timed out"
	case res.ExitCode == 0:
		rpt.Status = StatusSuccess
	default:
		rpt.Status = StatusFailed
		rpt.ErrorCode = ErrExecNonzero
		// 缺失 run.sh 走这个分支：exec.go 已填 exit_code=127 + output=
		// "run.sh not found"；这里补一条可读 error_message。
		if strings.Contains(string(res.Output), "run.sh not found") {
			rpt.ErrorMessage = "run.sh not found"
		} else {
			rpt.ErrorMessage = fmt.Sprintf("exec non-zero exit: %d", res.ExitCode)
		}
	}
	return r.cfg.Reporter.ReportTaskStatus(ctx, taskID, r.cfg.AgentID, rpt)
}

// applyOutput 把 output 字节流按阈值切片写进 Report。
func applyOutput(rpt *Report, output []byte) {
	if len(output) == 0 {
		return
	}
	if len(output) <= OutputInlineLimit {
		rpt.OutputPreview = string(output)
		return
	}
	preview, _ := stringx.TruncBytes(string(output), OutputPreviewLimit)
	rpt.OutputPreview = preview
	rpt.OutputTruncated = true
}

func (r *Runner) fail(ctx context.Context, taskID, code, msg string,
	exitCode int32, output []byte) error {
	rpt := Report{
		Status:       StatusFailed,
		ErrorCode:    code,
		ErrorMessage: msg,
		ExitCode:     exitCode,
		StartedAt:    nowUnix(),
		EndedAt:      nowUnix(),
	}
	if code == ErrCanceled {
		rpt.Status = StatusCanceled
	}
	if code == ErrPolicyDenied {
		rpt.Status = StatusDenied
	}
	applyOutput(&rpt, output)
	_ = r.cfg.Reporter.ReportTaskStatus(ctx, taskID, r.cfg.AgentID, rpt)
	return fmt.Errorf("taskrunner %s: %s", code, msg)
}

// sanitizeTaskID 把 task_id 投影成安全的目录名。
func sanitizeTaskID(taskID string) string {
	b := make([]byte, 0, len(taskID))
	for i := 0; i < len(taskID); i++ {
		c := taskID[i]
		switch {
		case c >= 'a' && c <= 'z',
			c >= 'A' && c <= 'Z',
			c >= '0' && c <= '9',
			c == '-', c == '_':
			b = append(b, c)
		default:
			b = append(b, '_')
		}
	}
	return string(b)
}

// md5File 流式计算本地文件的 MD5。
func md5File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func ctxCanceled(ctx context.Context) bool {
	return ctx != nil && ctx.Err() != nil
}
