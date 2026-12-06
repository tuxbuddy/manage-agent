// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

// Package action 提供 agent 端的路由器，负责把入站的 TASK_PUSH 帧
// 拆分成带类型的结构化动作。线上信封是 task-manager 的
// structuredEnvelope 序列化出的 JSON，形如 {kind, task_id, category,
// payload}：UpgradeAction 会被分派给 upgrade.Upgrader；ExecCmd /
// FilePull 在尚未接入对应执行器之前仅记录日志后丢弃。
package action

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"

	"go.uber.org/zap"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	"github.com/yi-nology/manage-agent/internal/connector"
	"github.com/yi-nology/manage-agent/internal/filepull"
	"github.com/yi-nology/manage-agent/internal/taskrunner"
	"github.com/yi-nology/manage-agent/internal/upgrade"
)

// Kind 用于区分 TaskAction 信封中的 oneof 分支。
type Kind string

const (
	KindExecCmd  Kind = "exec_cmd"
	KindUpgrade  Kind = "upgrade"
	KindFilePull Kind = "file_pull"
	// KindRunArtifact 对应 task-manager 的 RunArtifactAction：
	// 拉取 tar.gz 制品、解压、执行 run.sh。
	KindRunArtifact Kind = "run_artifact"
)

// Envelope 与 task-manager 的 structuredEnvelope 一一对应。
type Envelope struct {
	Kind     Kind            `json:"kind"`
	TaskID   string          `json:"task_id"`
	Category int32           `json:"category"`
	Payload  json.RawMessage `json:"payload"`
}

// UpgradeExecutor 是 Router 所用的 *upgrade.Upgrader 精简接口。
type UpgradeExecutor interface {
	Execute(ctx context.Context, taskID string, action upgrade.UpgradeAction) error
}

// FilePullExecutor 是 Router 所用的 *filepull.FilePuller 精简接口。
// 抽出独立接口使 router_test.go 可以摆脱真实的文件 I/O 与网关连接。
type FilePullExecutor interface {
	Execute(ctx context.Context, taskID string, action filepull.FilePullAction) error
}

// RunArtifactExecutor 是 Router 所用的 *taskrunner.Runner 精简接口。
// 签名与 FilePullExecutor 同形，方便 router 统一 dispatch 路径。
type RunArtifactExecutor interface {
	Execute(ctx context.Context, taskID string, action taskrunner.RunArtifactAction) error
}

// Router 注册到 connector.Dispatcher 上，处理 protocol.TypeTaskPush。
type Router struct {
	log        *zap.Logger
	upgrader   UpgradeExecutor
	puller     FilePullExecutor
	runner     RunArtifactExecutor
	exec       ExecRunner
	reporter   upgrade.Reporter
	fileRep    filepull.Reporter
	runnerRep  taskrunner.Reporter
	agentID    uint64
	upInFlight atomic.Bool
	// ctx 是后台分派 goroutine 的生命周期上下文。应继承 agent 的关闭
	// 信号（如 epoch-scoped context），使 agent 收到 SIGTERM/SIGINT 时
	// 在途的 upgrade / file_pull / run_artifact 能感知取消并退出。
	// 为 nil 时退化为 context.Background()（保持旧行为，便于测试）。
	ctx context.Context
}

// Options 汇总 Router 的依赖项。
type Options struct {
	Upgrader UpgradeExecutor
	Puller   FilePullExecutor
	// Runner 是 run_artifact 动作的执行器。为 nil 时 Router 会对该类
	// envelope 回复 ReasonInternal 错误，方便灰度阶段按需装配。
	Runner RunArtifactExecutor
	// Exec 是 exec_cmd 动作的执行器；为 nil 时按未实现回报。
	Exec     ExecRunner
	Reporter upgrade.Reporter
	// FileReporter 接收 Router 在分派给 puller 之前发出的文件拉取错误报告。
	// 为 nil 时，会把错误转换为 upgrade.Report 并改投 Reporter，确保
	// 运维仍能在日志中看到分派失败。
	FileReporter filepull.Reporter
	// RunnerReporter 接收 run_artifact 分派前的错误（如缺 Runner、
	// envelope 反序列化失败）。为 nil 时回落到 FileReporter/Reporter。
	RunnerReporter taskrunner.Reporter
	AgentID        uint64
	Log            *zap.Logger
	// Ctx 是后台分派 goroutine 的生命周期上下文。建议传入继承 agent
	// 关闭信号的 context（如 connectionSupervisor 的 epochCtx）。为 nil
	// 时退化为 context.Background()，行为与旧实现一致（无法感知取消）。
	Ctx context.Context
}

// NewRouter 构造一个 Router。logger 与 reporter 允许传 nil。
func NewRouter(opts Options) *Router {
	log := opts.Log
	if log == nil {
		log = zap.NewNop()
	}
	ctx := opts.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return &Router{
		log:       log,
		upgrader:  opts.Upgrader,
		puller:    opts.Puller,
		runner:    opts.Runner,
		reporter:  opts.Reporter,
		fileRep:   opts.FileReporter,
		runnerRep: opts.RunnerReporter,
		agentID:   opts.AgentID,
		ctx:       ctx,
	}
}

// HandleTaskPush 是 protocol.TypeTaskPush 的 connector.FrameHandler 实现。
// 它会快速返回；耗时操作放到后台 goroutine 中执行。
func (r *Router) HandleTaskPush(frame *protocol.Frame) {
	if frame == nil {
		return
	}
	env, err := decodeEnvelope(frame.Payload)
	if err != nil {
		r.log.Warn("task_push: decode envelope failed",
			zap.Uint32("seq", frame.SeqID), zap.Error(err))
		return
	}
	r.log.Debug("task_push received",
		zap.String("kind", string(env.Kind)),
		zap.String("task_id", env.TaskID),
		zap.Uint32("seq", frame.SeqID))

	switch env.Kind {
	case KindUpgrade:
		r.dispatchUpgrade(env)
	case KindExecCmd:
		r.dispatchExec(env)
	case KindFilePull:
		r.dispatchFilePull(env)
	case KindRunArtifact:
		r.dispatchRunArtifact(env)
	default:
		r.log.Warn("task_push: unknown action kind",
			zap.String("kind", string(env.Kind)),
			zap.String("task_id", env.TaskID))
		r.replyError(env, upgrade.ReasonInternal, "unknown action kind")
	}
}

// Register 把 r.HandleTaskPush 挂到 dispatcher 上。
func (r *Router) Register(d *connector.Dispatcher) {
	if d == nil {
		return
	}
	d.Register(protocol.TypeTaskPush, r.HandleTaskPush)
}

// dispatchUpgrade 解析 UpgradeAction 并放到独立 goroutine 中执行。
// 在交给 Upgrader 之前，并发的升级请求会被直接拒绝。
func (r *Router) dispatchUpgrade(env Envelope) {
	if r.upgrader == nil {
		r.log.Warn("upgrade action received but no upgrader wired",
			zap.String("task_id", env.TaskID))
		r.replyError(env, upgrade.ReasonInternal, "upgrader not configured")
		return
	}

	var act upgrade.UpgradeAction
	if err := json.Unmarshal(env.Payload, &act); err != nil {
		r.log.Warn("decode UpgradeAction failed",
			zap.String("task_id", env.TaskID), zap.Error(err))
		r.replyError(env, upgrade.ReasonInternal,
			"decode UpgradeAction: "+err.Error())
		return
	}

	if !r.upInFlight.CompareAndSwap(false, true) {
		r.log.Warn("upgrade rejected: already in progress",
			zap.String("task_id", env.TaskID))
		r.replyError(env, upgrade.ReasonInProgress,
			"another upgrade is already running")
		return
	}

	go func() {
		defer r.upInFlight.Store(false)
		if err := r.upgrader.Execute(r.ctx, env.TaskID, act); err != nil {
			r.log.Debug("upgrader execute returned error",
				zap.String("task_id", env.TaskID), zap.Error(err))
		}
	}()
}

// dispatchExec 解析 exec_cmd 并后台执行。
func (r *Router) dispatchExec(env Envelope) {
	if r.exec == nil {
		r.replyError(env, upgrade.ReasonInternal, "exec executor not configured")
		return
	}
	var act ExecCmdAction
	if err := json.Unmarshal(env.Payload, &act); err != nil {
		r.replyError(env, upgrade.ReasonInternal, "decode ExecCmdAction: "+err.Error())
		return
	}
	go func() {
		if err := r.exec.Execute(r.ctx, env.TaskID, act); err != nil {
			r.log.Debug("exec execute returned error", zap.String("task_id", env.TaskID), zap.Error(err))
		}
	}()
}

// dispatchFilePull 解析 FilePullAction 并放到独立 goroutine 中执行。
// 与升级不同，按 spec.md 的要求，文件拉取允许并发请求。
func (r *Router) dispatchFilePull(env Envelope) {
	if r.puller == nil {
		r.log.Warn("file_pull action received but no puller wired",
			zap.String("task_id", env.TaskID))
		r.replyFileError(env, filepull.ReasonInternal, "puller not configured")
		return
	}

	var act filepull.FilePullAction
	if err := json.Unmarshal(env.Payload, &act); err != nil {
		r.log.Warn("decode FilePullAction failed",
			zap.String("task_id", env.TaskID), zap.Error(err))
		r.replyFileError(env, filepull.ReasonInternal,
			"decode FilePullAction: "+err.Error())
		return
	}

	go func() {
		if err := r.puller.Execute(r.ctx, env.TaskID, act); err != nil {
			r.log.Debug("puller execute returned error",
				zap.String("task_id", env.TaskID), zap.Error(err))
		}
	}()
}

// dispatchRunArtifact 解析 RunArtifactAction 并后台执行。
// 与 file_pull 一样允许并发；同一 task_id 的多次下发由 task-manager
// 侧的幂等窗口约束，router 不再去重。
func (r *Router) dispatchRunArtifact(env Envelope) {
	if r.runner == nil {
		r.log.Warn("run_artifact action received but no runner wired",
			zap.String("task_id", env.TaskID))
		r.replyRunArtifactError(env, taskrunner.ErrDownload,
			"runner not configured")
		return
	}

	var act taskrunner.RunArtifactAction
	if err := json.Unmarshal(env.Payload, &act); err != nil {
		r.log.Warn("decode RunArtifactAction failed",
			zap.String("task_id", env.TaskID), zap.Error(err))
		r.replyRunArtifactError(env, taskrunner.ErrDownload,
			"decode RunArtifactAction: "+err.Error())
		return
	}

	go func() {
		if err := r.runner.Execute(r.ctx, env.TaskID, act); err != nil {
			r.log.Debug("runner execute returned error",
				zap.String("task_id", env.TaskID), zap.Error(err))
		}
	}()
}

// replyRunArtifactError 在 Router 来不及把 envelope 交给 Runner 时
// （空 runner / JSON 反序列化失败），用与 Runner 同构的 Report
// 让 task-manager 立即看到 per-agent 的 FAILED。
func (r *Router) replyRunArtifactError(env Envelope, code, detail string) {
	if r.runnerRep != nil {
		_ = r.runnerRep.ReportTaskStatus(context.Background(), env.TaskID, r.agentID,
			taskrunner.Report{
				Status:       taskrunner.StatusFailed,
				ErrorCode:    code,
				ErrorMessage: detail,
			})
		return
	}
	// 次优回落：把错误以 filepull.Reporter 投出去；它走同一帧类型。
	if r.fileRep != nil {
		_ = r.fileRep.ReportTaskStatus(context.Background(), env.TaskID, r.agentID,
			filepull.Report{
				Status: filepull.StatusError,
				Reason: filepull.ReasonInternal,
				Detail: "run_artifact dispatch failed: " + detail,
			})
		return
	}
	// 最末级回落：转成 upgrade.Reporter；日志级保底。
	if r.reporter != nil {
		_ = r.reporter.ReportTaskStatus(context.Background(), env.TaskID, r.agentID,
			upgrade.Report{
				Status: upgrade.StatusError,
				Reason: upgrade.ReasonInternal,
				Detail: "run_artifact dispatch failed: " + detail,
			})
	}
}

// replyFileError 是 replyError 的文件拉取版本。配置了 filepull.Reporter
// 时优先使用它；否则桥接到 upgrade.Reporter，至少让运维日志能记录到失败。
func (r *Router) replyFileError(env Envelope, reason, detail string) {
	if r.fileRep != nil {
		_ = r.fileRep.ReportTaskStatus(context.Background(), env.TaskID, r.agentID, filepull.Report{
			Status: filepull.StatusError,
			Reason: reason,
			Detail: detail,
		})
		return
	}
	if r.reporter != nil {
		_ = r.reporter.ReportTaskStatus(context.Background(), env.TaskID, r.agentID, upgrade.Report{
			Status: upgrade.StatusError,
			Reason: reason,
			Detail: detail,
		})
	}
}

// replyError 同步发出一条错误报告。
func (r *Router) replyError(env Envelope, reason, detail string) {
	if r.reporter == nil {
		return
	}
	_ = r.reporter.ReportTaskStatus(context.Background(), env.TaskID, r.agentID, upgrade.Report{
		Status: upgrade.StatusError,
		Reason: reason,
		Detail: detail,
	})
}

func decodeEnvelope(payload []byte) (Envelope, error) {
	if len(payload) == 0 {
		return Envelope{}, errors.New("empty payload")
	}
	var env Envelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return Envelope{}, fmt.Errorf("json: %w", err)
	}
	if env.Kind == "" {
		return Envelope{}, errors.New("envelope.kind missing")
	}
	return env, nil
}

// ExecRunner 是 exec_cmd 动作的执行器接口。
type ExecRunner interface {
	Execute(ctx context.Context, taskID string, action ExecCmdAction) error
}
