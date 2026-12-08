package httpreport

import (
	"context"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
)

const (
	// pluginQueueDepth 是待上传插件数据的队列深度；溢出时丢最旧保最新。
	pluginQueueDepth = 256
	// pluginUploadDeadline 是单条消息的总上传时间预算（含重试），
	// 避免控制面不可用时单条消息长时间占住上传循环。
	pluginUploadDeadline = 30 * time.Second
	pluginUploadAttempts = 3
)

// pendingReport 是队列中的一条插件数据。
type pendingReport struct {
	data   []byte
	taskID uint64
}

// PluginReporter 把 Unix socket 收到的插件原始数据转发到 manage-service。
// 与 TCP 模式的 data.Reporter 接口保持一致，便于 datachan.Server 复用。
//
// 上传异步化：Report 只入队立即返回，socket 读取循环不再被网络重试阻塞；
// 队列有界（满时丢最旧），控制面长时间不可用不会撑大内存，也不会
// 让插件因背压卡死（此前同步重试最多阻塞 socket 读取约 96s）。
type PluginReporter struct {
	client  *Client
	agentID func() uint64
	log     *zap.Logger

	queue   chan pendingReport
	dropped atomic.Int64
}

// NewPluginReporter 构造插件数据上报器并启动单个上传 goroutine。
func NewPluginReporter(ctx context.Context, client *Client, agentID func() uint64, log *zap.Logger) *PluginReporter {
	r := &PluginReporter{
		client:  client,
		agentID: agentID,
		log:     log,
		queue:   make(chan pendingReport, pluginQueueDepth),
	}
	go r.uploadLoop(ctx)
	return r
}

// Report 实现 datachan/server.Reporter：入队即返回，不做同步上传。
func (r *PluginReporter) Report(data []byte, taskID uint64) error {
	if len(data) == 0 || r.agentID() == 0 {
		return nil
	}
	item := pendingReport{data: data, taskID: taskID}
	select {
	case r.queue <- item:
		return nil
	default:
	}
	// 队列满：丢最旧、保最新（指标类数据新值更有价值）。
	select {
	case <-r.queue:
		r.dropped.Add(1)
	default:
	}
	select {
	case r.queue <- item:
	default:
		r.dropped.Add(1)
	}
	if d := r.dropped.Load(); d%100 == 1 {
		r.log.Warn("plugin report queue overflow, dropping oldest",
			zap.Int64("dropped_total", d), zap.Uint64("task_id", taskID))
	}
	return nil
}

// uploadLoop 依次上传队列中的数据；每条消息有总时间预算，超时放弃并记录。
func (r *PluginReporter) uploadLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-r.queue:
			r.uploadOne(ctx, item)
		}
	}
}

func (r *PluginReporter) uploadOne(ctx context.Context, item pendingReport) {
	deadline := time.Now().Add(pluginUploadDeadline)
	var err error
	for attempt := 0; attempt < pluginUploadAttempts; attempt++ {
		id := r.agentID()
		if id == 0 {
			return
		}
		callCtx, cancel := context.WithDeadline(ctx, deadline)
		err = r.client.UploadPluginData(callCtx, id, item.data)
		cancel()
		if err == nil {
			return
		}
		if ctx.Err() != nil {
			return
		}
		if r.log != nil {
			r.log.Warn("upload plugin data failed",
				zap.Uint64("task_id", item.taskID),
				zap.Int("attempt", attempt+1), zap.Error(err))
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		delay := time.Duration(attempt+1) * time.Second
		if delay > remaining {
			delay = remaining
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
	if r.log != nil {
		r.log.Error("plugin data dropped after retries",
			zap.Uint64("task_id", item.taskID), zap.Error(err))
	}
}
