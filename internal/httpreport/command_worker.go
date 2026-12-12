package httpreport

import (
	"context"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/policy"
)

const (
	defaultCommandPollInterval = 5 * time.Second
	minCommandPollInterval     = 2 * time.Second
	defaultCommandWorkers      = 2
	maxCommandWorkers          = 8
	reportTimeout              = 10 * time.Second
	reportAttempts             = 3
)

// commandWorker 负责执行单条命令并回传结果。
type commandWorker struct {
	client *Client
	// agentID 动态读取当前节点 ID：重注册会换发新 ID，上报必须跟随。
	agentID func() uint64
	workDir string
	// policy 是节点本地策略引擎（manage-agent#29）；nil = 不裁决。
	policy    *policy.Engine
	maxOutput int64
	// hostRoot 非空时命令在宿主机根文件系统内执行（k8s 里是 /host），
	// 让 df、tail /var/log/... 这类命令看到宿主机而不是容器。
	hostRoot string
	log      logx.Logger
}

func newCommandWorker(client *Client, agentID func() uint64, workDir string, maxOutput int64,
	hostRoot string, pol *policy.Engine, log logx.Logger,
) *commandWorker {
	return &commandWorker{
		client:    client,
		agentID:   agentID,
		workDir:   workDir,
		policy:    pol,
		maxOutput: maxOutput,
		hostRoot:  hostRoot,
		log:       log,
	}
}

// loop 从队列取任务执行；ctx 取消时退出（在途命令会被 ExecuteCommand 终止）。
func (w *commandWorker) loop(ctx context.Context, queue <-chan CommandTask) {
	for {
		select {
		case <-ctx.Done():
			return
		case task, ok := <-queue:
			if !ok {
				return
			}
			w.process(ctx, task)
		}
	}
}

// process 执行一条命令并回传；回传失败按指数退避重试。
// 执行前先过节点本地策略（manage-agent#29）：命令行黑/白名单与超时上限，
// 不满足即拒绝执行，并以 status="denied" 的 CommandReport 回执，
// 控制面据此区分「节点拒了」与「执行失败」。
func (w *commandWorker) process(ctx context.Context, task CommandTask) {
	if d := w.policy.CheckAction("command"); !d.Allowed {
		w.log.Warn("command task denied by local policy",
			"action_id", task.ActionID, "reason", d.Reason)
		w.deliver(ctx, task, CommandReport{
			Status:     ReportStatusDenied,
			Error:      d.Message(),
			StartedAt:  time.Now().Unix(),
			FinishedAt: time.Now().Unix(),
		})
		return
	}
	if d := w.policy.CheckCommand(task.CommandLine); !d.Allowed {
		w.log.Warn("command task denied by local policy",
			"action_id", task.ActionID, "reason", d.Reason)
		w.deliver(ctx, task, CommandReport{
			Status:     ReportStatusDenied,
			Error:      d.Message(),
			StartedAt:  time.Now().Unix(),
			FinishedAt: time.Now().Unix(),
		})
		return
	}
	if d := w.policy.CheckTimeout(time.Duration(task.TimeoutSec) * time.Second); !d.Allowed {
		w.log.Warn("command task denied by local policy",
			"action_id", task.ActionID, "reason", d.Reason)
		w.deliver(ctx, task, CommandReport{
			Status:     ReportStatusDenied,
			Error:      d.Message(),
			StartedAt:  time.Now().Unix(),
			FinishedAt: time.Now().Unix(),
		})
		return
	}
	w.log.Info("executing command task",
		"action_id", task.ActionID,
		"title", task.Title,
		"batch_id", task.BatchID,
		"host_root", w.hostRoot)
	started := time.Now()
	var execution CommandExecution
	if w.hostRoot != "" {
		execution = ExecuteCommandInHost(ctx, w.hostRoot, w.workDir, task.CommandLine,
			time.Duration(task.TimeoutSec)*time.Second, w.maxOutput)
	} else {
		execution = ExecuteCommand(ctx, w.workDir, task.CommandLine,
			time.Duration(task.TimeoutSec)*time.Second, w.maxOutput)
	}
	w.log.Info("command task finished",
		"action_id", task.ActionID,
		"status", execution.Status,
		"exit_code", execution.ExitCode,
		"elapsed", time.Since(started))

	w.deliver(ctx, task, CommandReport{
		Status:     execution.Status,
		ExitCode:   execution.ExitCode,
		Output:     execution.Output,
		Error:      execution.Error,
		StartedAt:  execution.StartedAt,
		FinishedAt: execution.FinishedAt,
	})
}

// deliver 把一条命令结果（执行结果或策略拒绝回执）回传控制面，
// 失败按指数退避重试 reportAttempts 次。
func (w *commandWorker) deliver(ctx context.Context, task CommandTask, report CommandReport) {
	delay := time.Second
	for attempt := 1; attempt <= reportAttempts; attempt++ {
		reportCtx, cancel := context.WithTimeout(context.Background(), reportTimeout)
		err := w.client.ReportCommandTask(reportCtx, w.agentID(), task.ActionID, report)
		cancel()
		if err == nil {
			return
		}
		w.log.Warn("report command result failed",
			"action_id", task.ActionID,
			"attempt", attempt,
			logx.ErrKey, err)
		if attempt == reportAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay *= 2
	}
	w.log.Error("command result could not be reported; control plane will time it out",
		"action_id", task.ActionID)
}
