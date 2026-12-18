package httpreport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/oekit/concurrency/retry"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/metrics"
	"github.com/tuxbuddy/manage-agent/internal/outbox"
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
	policy *policy.Engine
	// outbox 是结果持久化 Outbox（issue #3）；nil = 旧的尽力而为直传。
	outbox    *outbox.Store
	maxOutput int64
	// hostRoot 非空时命令在宿主机根文件系统内执行（k8s 里是 /host），
	// 让 df、tail /var/log/... 这类命令看到宿主机而不是容器。
	// hostRoot 生效即进入特权执行面（issue #5）：命令行必须命中
	// hostAllow 白名单（内置只读诊断集合 + command_host_allow 扩展，
	// hostDeny 优先拒绝）才执行。
	hostRoot  string
	hostAllow []string
	hostDeny  []string
	log       logx.Logger
}

func newCommandWorker(client *Client, agentID func() uint64, workDir string, maxOutput int64,
	hostRoot string, hostAllow, hostDeny []string, pol *policy.Engine, ob *outbox.Store, log logx.Logger,
) *commandWorker {
	return &commandWorker{
		client:    client,
		agentID:   agentID,
		workDir:   workDir,
		policy:    pol,
		outbox:    ob,
		maxOutput: maxOutput,
		hostRoot:  hostRoot,
		hostAllow: hostAllow,
		hostDeny:  hostDeny,
		log:       log,
	}
}

// allowPatterns 返回特权面完整白名单：内置只读诊断 + 显式扩展。
func (w *commandWorker) allowPatterns() []string {
	patterns := make([]string, 0, len(defaultHostCommandPatterns)+len(w.hostAllow))
	patterns = append(patterns, defaultHostCommandPatterns...)
	return append(patterns, w.hostAllow...)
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
	metrics.CommandsRunning.Inc()
	defer metrics.CommandsRunning.Dec()
	// Outbox 去重（issue #3）：该命令已有未投递结果时不再重复执行
	// （防重复变更），只把存量结果提前到本轮补发。
	if w.outbox != nil {
		taskKey := strconv.FormatUint(task.ActionID, 10)
		if existing, found, err := w.outbox.FindPending(outbox.KindCommand, taskKey); err == nil && found {
			w.log.Warn("command task already has unreported result; skipping re-execution",
				"action_id", task.ActionID, "outbox_id", existing.ID)
			_ = w.outbox.RequeueNow(existing.ID)
			return
		}
	}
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
	// 特权面白名单（issue #5）：hostRoot 生效时命令以宿主机视角执行，
	// 只放行白名单内的结构化形态；拒绝也走结构化 denied 回执 + 审计。
	if w.hostRoot != "" {
		decision := checkHostCommand(task.CommandLine, w.allowPatterns(), w.hostDeny)
		auditHostCommand(w.log, decision.Allowed, task.ActionID, task.CommandLine, decision.Reason)
		if !decision.Allowed {
			w.deliver(ctx, task, CommandReport{
				Status:     ReportStatusDenied,
				Error:      "DENIED_BY_HOST_WHITELIST: " + decision.Reason,
				StartedAt:  time.Now().Unix(),
				FinishedAt: time.Now().Unix(),
			})
			return
		}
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
	// 执行耗时只对真正执行过的任务取样；拒绝回执在 deliver 里只计数。
	metrics.CommandDuration.Observe(time.Since(started).Seconds())

	w.deliver(ctx, task, CommandReport{
		Status:     execution.Status,
		ExitCode:   execution.ExitCode,
		Output:     execution.Output,
		Error:      execution.Error,
		StartedAt:  execution.StartedAt,
		FinishedAt: execution.FinishedAt,
	})
}

// deliver 把一条命令结果（执行结果或策略拒绝回执）投递给控制面。
//
// 有 Outbox 时（issue #3）：结果先落盘（幂等键 task_id|attempt|fencing），
// 再经 SendWithOutbox 立即投递（内含 reportAttempts 次短重试）；成功标记
// acked，失败排期后由 Dispatcher 慢速补发——进程退出/断线都不再丢结果。
// 无 Outbox 时退化为旧的「尽力而为 + 指数退避直传」。
func (w *commandWorker) deliver(ctx context.Context, task CommandTask, report CommandReport) {
	// 结果计数的唯一出口：执行、超时、策略拒绝都汇到这里，按状态归一。
	metrics.CommandsTotal.WithLabelValues(metrics.StatusResult(report.Status)).Inc()
	if w.outbox == nil {
		w.sendWithRetry(ctx, task.ActionID, report)
		return
	}
	payload, err := json.Marshal(report)
	if err != nil {
		// 载荷只有字符串/整数，理论不可达；退化直传兜底。
		w.log.Warn("marshal command report failed; sending without outbox",
			"action_id", task.ActionID, logx.ErrKey, err)
		w.sendWithRetry(ctx, task.ActionID, report)
		return
	}
	err = outbox.SendWithOutbox(ctx, w.outbox, outbox.KindCommand,
		strconv.FormatUint(task.ActionID, 10), task.ActionID, w.agentID(), "", payload,
		func(sendCtx context.Context, e outbox.Entry) error {
			rpt := report
			rpt.Attempt = e.Attempt
			rpt.FencingToken = e.FencingToken
			return w.sendReport(sendCtx, e.RefID, rpt)
		}, w.log)
	if err != nil && !errors.Is(err, outbox.ErrDuplicate) && ctx.Err() == nil {
		w.log.Error("command result left pending in outbox; dispatcher will re-deliver",
			"action_id", task.ActionID, logx.ErrKey, err)
	}
}

// sendReport 单次结果回传，失败按指数退避重试 reportAttempts 次。
func (w *commandWorker) sendReport(ctx context.Context, actionID uint64, report CommandReport) error {
	err := retry.Do(ctx, retry.Config{
		Attempts:    reportAttempts,
		Delay:       time.Second,
		Exponential: true,
	}, func(attempt int) error {
		reportCtx, cancel := context.WithTimeout(context.Background(), reportTimeout)
		err := w.client.ReportCommandTask(reportCtx, w.agentID(), actionID, report)
		cancel()
		if err == nil {
			return nil
		}
		w.log.Warn("report command result failed",
			"action_id", actionID,
			"attempt", attempt,
			logx.ErrKey, err)
		return err
	})
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("report attempts exhausted for action %d", actionID)
}

// sendWithRetry 是未接 Outbox 时的历史路径：直传 + 退避，失败只留日志。
func (w *commandWorker) sendWithRetry(ctx context.Context, actionID uint64, report CommandReport) {
	if err := w.sendReport(ctx, actionID, report); err != nil && ctx.Err() == nil {
		w.log.Error("command result could not be reported; control plane will time it out",
			"action_id", actionID)
	}
}
