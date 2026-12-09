package httpreport

import (
	"context"
	"time"

	"github.com/oekit/logx"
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
	agentID   func() uint64
	workDir   string
	maxOutput int64
	// hostRoot 非空时命令在宿主机根文件系统内执行（k8s 里是 /host），
	// 让 df、tail /var/log/... 这类命令看到宿主机而不是容器。
	hostRoot string
	log      logx.Logger
}

func newCommandWorker(client *Client, agentID func() uint64, workDir string, maxOutput int64,
	hostRoot string, log logx.Logger,
) *commandWorker {
	return &commandWorker{
		client:    client,
		agentID:   agentID,
		workDir:   workDir,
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
func (w *commandWorker) process(ctx context.Context, task CommandTask) {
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

	report := CommandReport{
		Status:     execution.Status,
		ExitCode:   execution.ExitCode,
		Output:     execution.Output,
		Error:      execution.Error,
		StartedAt:  execution.StartedAt,
		FinishedAt: execution.FinishedAt,
	}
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
