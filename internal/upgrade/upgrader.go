// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package upgrade

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
)

// UpgradeAction 是 proto/task/action.proto 中 UpgradeAction 的内存映射。
// 字段名与 proto 完全对应，使得未来切换为 proto.Marshal / Unmarshal
// 仅需一行代码改动。
type UpgradeAction struct {
	ArtifactID    string `json:"artifact_id"`
	TargetVersion string `json:"target_version"`
	MD5           string `json:"md5"`
	ArtifactURL   string `json:"artifact_url,omitempty"`
}

// 在通过 Reporter 上传的 JSON 结果中携带的 status 字符串。它们是服务间
// 契约的一部分（task-manager 把 JSON 原文持久化到 task_targets.result），
// 必须保持稳定。
const (
	StatusOK            = "ok"
	StatusAlreadyLatest = "already_latest"
	StatusError         = "error"

	ReasonDownloadFailed = "download_failed"
	ReasonMD5Mismatch    = "md5_mismatch"
	ReasonReplaceFailed  = "replace_failed"
	ReasonInternal       = "internal_error"
	ReasonInProgress     = "upgrade_in_progress"

	// exitGracePeriod 是升级成功后调用 ExitFunc 前的确定性等待时间。
	// 用于给 reporter 刷写缓冲留出窗口（见 issue IK2CN1）。
	exitGracePeriod = 500 * time.Millisecond
)

// Report 是最终落到 task_targets.result（≤64KB）中的 JSON 信封。
// 形态映射 design.md §D3，刻意采用扁平 map 以便阅读 DB 的人能直接 grep。
type Report struct {
	Status     string `json:"status"`
	Version    string `json:"version,omitempty"`
	MD5        string `json:"md5,omitempty"`
	ReplacedAt int64  `json:"replaced_at,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// Reporter 是升级器按目标维度上报状态的下游接收方。它被抽出为接口，
// 这样上层接线（TASK_STATUS 帧 → Gateway → TaskManager.ReportTaskStatus）
// 可以在后续变更中分层接入而无需触及 Upgrader 的语义。
type Reporter interface {
	ReportTaskStatus(ctx context.Context, taskID string, agentID uint64, rpt Report) error
}

// LogReporter 是在尚未接入真实 Reporter 时使用的默认实现。它写一行
// 结构化的 INFO 日志，使运维仍能从 agent 日志中观察升级结果。
type LogReporter struct {
	Log *zap.Logger
}

// ReportTaskStatus 把报告写到所配置的日志记录器。
func (r *LogReporter) ReportTaskStatus(_ context.Context, taskID string, agentID uint64, rpt Report) error {
	if r == nil || r.Log == nil {
		return nil
	}
	r.Log.Info("upgrade report",
		zap.String("task_id", taskID),
		zap.Uint64("agent_id", agentID),
		zap.String("status", rpt.Status),
		zap.String("version", rpt.Version),
		zap.String("md5", rpt.MD5),
		zap.String("reason", rpt.Reason),
		zap.String("detail", rpt.Detail),
		zap.Int64("replaced_at", rpt.ReplacedAt))
	return nil
}

// Config 汇总 Upgrader 在运行时所需的可调参数。
type Config struct {
	// AgentID 会在每个 TaskStatusRpt 中回填。
	AgentID uint64
	// ExecutablePath 是 agent 二进制的绝对路径；测试可以覆盖为临时
	// 文件。为空时在 Execute 中惰性使用 os.Executable() 的结果。
	ExecutablePath string
	// TempSuffix 追加在 ExecutablePath 后形成下载目标（默认 ".new"）。
	// 与 ExecutablePath 同目录以便 os.Rename 留在同一文件系统（原子）。
	TempSuffix string
	// DownloadTimeout 限制 ArtifactClient.DownloadChunks 调用的耗时。
	// 0 表示不再额外加超时。
	DownloadTimeout time.Duration
	// ExitFunc 在二进制成功替换后被调用；随后由 supervisor 重启进程。
	// 测试注入一个 no-op。
	ExitFunc func(code int)
}

// Upgrader 执行升级五步流程（CheckVersion → Download → Verify →
// Replace → Report）。同一个 Upgrader 实例必须把它的 Execute 调用
// 串行化；agent 级别的 router 通过一个 in-flight 标志强制这一点。
type Upgrader struct {
	client   ArtifactClient
	reporter Reporter
	log      *zap.Logger
	cfg      Config

	inFlight atomic.Bool
	// executablePathFn 供测试在不修改 Config 结构的前提下打桩 os.Executable。
	executablePathFn func() (string, error)
}

// NewUpgrader 构造一个生产环境 Upgrader。调用方负责保证 client 与
// reporter 非 nil。
func NewUpgrader(client ArtifactClient, reporter Reporter, cfg Config, log *zap.Logger) *Upgrader {
	if log == nil {
		log = zap.NewNop()
	}
	if cfg.TempSuffix == "" {
		cfg.TempSuffix = ".new"
	}
	if cfg.ExitFunc == nil {
		cfg.ExitFunc = os.Exit
	}
	u := &Upgrader{
		client:           client,
		reporter:         reporter,
		log:              log,
		cfg:              cfg,
		executablePathFn: os.Executable,
	}
	return u
}

// Execute 为单个 UpgradeAction 执行升级流程。可以从 action router
// 派生的 goroutine 中调用。并发的 Execute 调用会以 ReasonInProgress
// 被拒绝。
func (u *Upgrader) Execute(ctx context.Context, taskID string, action UpgradeAction) error {
	if !u.inFlight.CompareAndSwap(false, true) {
		u.report(ctx, taskID, Report{
			Status: StatusError,
			Reason: ReasonInProgress,
		})
		return errors.New("upgrade already in progress")
	}
	defer u.inFlight.Store(false)

	if action.MD5 == "" {
		u.report(ctx, taskID, Report{
			Status: StatusError,
			Reason: ReasonInternal,
			Detail: "UpgradeAction requires md5",
		})
		return errors.New("UpgradeAction requires md5")
	}

	execPath, err := u.resolveExecPath()
	if err != nil {
		u.report(ctx, taskID, Report{
			Status: StatusError,
			Reason: ReasonInternal,
			Detail: "resolve executable: " + err.Error(),
		})
		return err
	}

	// ---------------- 1. CheckVersion ----------------
	localMD5, err := fileMD5(execPath)
	if err != nil {
		// 缺失二进制在操作系统层面是致命错误，但对升级流程而言不是——
		// 我们仍然尝试下载并替换。
		u.log.Warn("local binary md5 failed; proceeding with download",
			zap.String("path", execPath), zap.Error(err))
	}
	if localMD5 != "" && localMD5 == action.MD5 {
		u.log.Info("agent already at target version",
			zap.String("md5", action.MD5),
			zap.String("target_version", action.TargetVersion))
		return u.report(ctx, taskID, Report{
			Status:  StatusAlreadyLatest,
			Version: action.TargetVersion,
			MD5:     action.MD5,
		})
	}

	// ---------------- 2. Download ----------------
	tmpPath := execPath + u.cfg.TempSuffix
	// 打开前清理上次失败运行残留的部分文件。
	_ = os.Remove(tmpPath)
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return u.reportErr(ctx, taskID, ReasonInternal, "open temp: "+err.Error())
	}
	dlCtx := ctx
	if u.cfg.DownloadTimeout > 0 {
		var cancel context.CancelFunc
		dlCtx, cancel = context.WithTimeout(ctx, u.cfg.DownloadTimeout)
		defer cancel()
	}
	dlErr := u.client.DownloadChunks(dlCtx, action.MD5, action.ArtifactID, f)
	// 在校验/重命名前关闭文件，使 Windows 风格的语义也能安全运行。
	_ = f.Close()
	if dlErr != nil {
		_ = os.Remove(tmpPath)
		return u.reportErr(ctx, taskID, ReasonDownloadFailed, dlErr.Error())
	}

	// ---------------- 3. Verify ----------------
	got, err := fileMD5(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return u.reportErr(ctx, taskID, ReasonInternal, "verify md5: "+err.Error())
	}
	if got != action.MD5 {
		_ = os.Remove(tmpPath)
		return u.reportErr(ctx, taskID, ReasonMD5Mismatch,
			fmt.Sprintf("expected %s, got %s", action.MD5, got))
	}

	// ---------------- 4. Replace ----------------
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		_ = os.Remove(tmpPath)
		return u.reportErr(ctx, taskID, ReasonReplaceFailed, "chmod: "+err.Error())
	}
	if err := os.Rename(tmpPath, execPath); err != nil {
		_ = os.Remove(tmpPath)
		return u.reportErr(ctx, taskID, ReasonReplaceFailed, "rename: "+err.Error())
	}

	// ---------------- 5. Report + Exit ----------------
	now := time.Now().Unix()
	if rerr := u.report(ctx, taskID, Report{
		Status:     StatusOK,
		Version:    action.TargetVersion,
		MD5:        action.MD5,
		ReplacedAt: now,
	}); rerr != nil {
		// 报告失败仅记录日志，不会回滚替换——supervisor 反正会重启
		// 我们，下一次心跳/任务也能体现新版本。
		u.log.Warn("upgrade report failed", zap.Error(rerr))
	}

	u.log.Info("agent binary replaced; exiting for supervisor restart",
		zap.String("path", execPath),
		zap.String("version", action.TargetVersion),
		zap.String("md5", action.MD5))
	// 给 reporter 确定性时间冲刷缓冲后再退出。
	// 原实现在 goroutine 中立即调用 ExitFunc（默认 os.Exit），os.Exit 会终止所有
	// goroutine 且不保证 defer 执行，reporter 缓冲实际来不及刷写（见 issue IK2CN1）。
	// 改用 time.AfterFunc 延迟退出：Execute 仍立即返回 nil 不阻塞调用方，但退出时机
	// 确定推迟 exitGracePeriod，给 reporter 刷写缓冲留出窗口。
	time.AfterFunc(exitGracePeriod, func() { u.cfg.ExitFunc(0) })
	return nil
}

// -----------------------------------------------------------------------------
// 内部辅助函数
// -----------------------------------------------------------------------------

func (u *Upgrader) resolveExecPath() (string, error) {
	if u.cfg.ExecutablePath != "" {
		return u.cfg.ExecutablePath, nil
	}
	p, err := u.executablePathFn()
	if err != nil {
		return "", err
	}
	return filepath.Clean(p), nil
}

func (u *Upgrader) reportErr(ctx context.Context, taskID, reason, detail string) error {
	_ = u.report(ctx, taskID, Report{
		Status: StatusError,
		Reason: reason,
		Detail: detail,
	})
	return fmt.Errorf("upgrade %s: %s", reason, detail)
}

func (u *Upgrader) report(ctx context.Context, taskID string, rpt Report) error {
	if u.reporter == nil {
		return nil
	}
	return u.reporter.ReportTaskStatus(ctx, taskID, u.cfg.AgentID, rpt)
}

// fileMD5 计算 path 指向文件的十六进制 md5。文件不存在时返回
// ("", os.ErrNotExist)。
func fileMD5(path string) (string, error) {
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

// -----------------------------------------------------------------------------
// 暴露给 action router 与需要观察 Report 线上形态的测试使用的 JSON 辅助函数。
// -----------------------------------------------------------------------------

// MarshalReport 把 rpt 编码为存入 task_targets.result 的精确字节。
// 作为包级辅助函数，避免各调用点（router_test、upgrader_test）各自
// 重新实现字段布局。
func MarshalReport(rpt Report) ([]byte, error) {
	return json.Marshal(rpt)
}

// UnmarshalReport 是 MarshalReport 的反函数。
func UnmarshalReport(b []byte) (Report, error) {
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return Report{}, err
	}
	return r, nil
}
