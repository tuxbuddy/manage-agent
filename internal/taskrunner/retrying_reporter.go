// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package taskrunner

import (
	"context"
	"errors"
	"fmt"

	"go.uber.org/zap"
)

// RetryingReporter 是一个 Reporter 装饰器：
//   - 调 inner.ReportTaskStatus；失败走 BackoffPolicy 重试。
//   - 重试全部耗尽仍失败 → 落 spool（若提供）供 agent 重启后 Replay。
//   - 落 spool 成功也视为 ReportTaskStatus 成功返回 nil，避免上层 Runner
//     因 report 失败而把 task 标成异常（task-manager 侧 sweeper 会兜住
//     超时场景）。
//
// 字段全是 public，生产装配在 cmd/ocm-agent/main.go 赋值即可。
type RetryingReporter struct {
	Inner  Reporter      // 真正的传输层 Reporter（如 trpc client）
	Spool  *ReportSpool  // 可为 nil → 重试耗尽直接返回 error
	Policy BackoffPolicy // 默认 defaultReportBackoff
	Log    *zap.Logger
}

// ReportTaskStatus 实现 Reporter 接口。
func (r *RetryingReporter) ReportTaskStatus(ctx context.Context,
	taskID string, agentID uint64, rpt Report) error {
	if r == nil || r.Inner == nil {
		return errors.New("RetryingReporter: Inner is nil")
	}
	log := r.Log
	if log == nil {
		log = zap.NewNop()
	}
	pol := r.Policy
	if pol.MaxAttempts <= 0 {
		pol = defaultReportBackoff
	}

	err := retryWithBackoff(ctx, pol, func(ctx context.Context, attempt int) error {
		if err := r.Inner.ReportTaskStatus(ctx, taskID, agentID, rpt); err != nil {
			log.Warn("report attempt failed",
				zap.String("task_id", taskID),
				zap.Uint64("agent_id", agentID),
				zap.Int("attempt", attempt),
				zap.Error(err))
			return err
		}
		return nil
	})
	if err == nil {
		return nil
	}

	// 所有重试耗尽 → 尝试落 spool。
	if r.Spool == nil {
		log.Error("report delivery failed; no spool configured",
			zap.String("task_id", taskID), zap.Error(err))
		return fmt.Errorf("report delivery failed: %w", err)
	}
	if _, sErr := r.Spool.Persist(taskID, agentID, rpt); sErr != nil {
		log.Error("report delivery failed and spool persist failed",
			zap.String("task_id", taskID),
			zap.NamedError("deliver_err", err),
			zap.NamedError("spool_err", sErr))
		return fmt.Errorf("report delivery failed (spool also failed: %v): %w", sErr, err)
	}
	log.Warn("report delivery failed; saved to spool for replay",
		zap.String("task_id", taskID),
		zap.Uint64("agent_id", agentID),
		zap.Error(err))
	return nil // 落 spool 成功视作交付成功（异步重送保证最终一致）
}

// ReplayFromSpool 在 agent 启动时调用：把磁盘上残留的 spool 文件
// 通过 inner 再发一次；成功的删除，失败的保留到下次 Replay。
func (r *RetryingReporter) ReplayFromSpool(ctx context.Context) (ok, fail int, err error) {
	if r == nil || r.Spool == nil {
		return 0, 0, nil
	}
	if r.Inner == nil {
		return 0, 0, errors.New("RetryingReporter: Inner is nil")
	}
	return r.Spool.Replay(ctx, r.Inner.ReportTaskStatus)
}
