// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package data

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	commonpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/common"
	datapb "gitee.com/OpenCloudOS/ocmanager/tms/proto/data"
	"github.com/tuxbuddy/manage-agent/internal/connector"
)

const fragmentSize = 64 * 1024 // 64KB

// ErrLargeReporterNotConfigured 在调用方传入大于 fragmentSize 的载荷
// 但未通过 SetLargeReporter 接入 LargeReporter 时由 Report 返回。
// 这是一个程序员错误：cmd/ocm-agent/main.go 必须调用 SetLargeReporter，
// 或者接受超尺寸载荷会被拒绝的事实。
var ErrLargeReporterNotConfigured = errors.New("large-data path not configured, call SetLargeReporter")

// retryBackoff 是对未确认小数据报文应用的退避表。
// 含义：waitAfterAttempt[i] 是第 (i+1) 次发送与第 (i+2) 次发送之间的等待时长。
// 总发送尝试次数 = 1（首次） + len(retryBackoff) = 4。
var retryBackoff = []time.Duration{
	5 * time.Second,
	15 * time.Second,
	45 * time.Second,
	135 * time.Second,
}

// reporterMetrics 收集对 Prometheus 友好的可靠性计数器。
type reporterMetrics struct {
	sentTotal       uint64
	ackSuccessTotal uint64
	ackFailTotal    uint64
	retryTotal      uint64
	dropTotal       uint64
}

// Reporter 负责向后端可靠地上报数据。
type Reporter struct {
	conn     *connector.Connector
	agentID  uint64
	log      *zap.Logger
	pending  *PendingQueue
	metrics  reporterMetrics
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup

	largeMu sync.Mutex
	large   *LargeReporter // 可选；调用 SetLargeReporter 之前为 nil
}

// NewReporter 创建一个新的数据上报器。调用方必须调用 Start 启动重试
// 调度协程，并在结束时调用 Stop 干净地关闭。
func NewReporter(conn *connector.Connector, agentID uint64, log *zap.Logger) *Reporter {
	return &Reporter{
		conn:    conn,
		agentID: agentID,
		log:     log,
		pending: NewPendingQueue(1000),
		stopCh:  make(chan struct{}),
	}
}

// Start 启动重试调度协程与指标定时器。
func (r *Reporter) Start() {
	r.wg.Add(2)
	go func() {
		defer r.wg.Done()
		r.retryLoop()
	}()
	go func() {
		defer r.wg.Done()
		r.metricsLoop()
	}()
}

// Stop 停止后台协程并等待其退出。
func (r *Reporter) Stop() {
	r.stopOnce.Do(func() {
		close(r.stopCh)
	})
	r.wg.Wait()
}

// SetLargeReporter 接入可选的大数据上报器。最多在启动期间调用一次；
// 后续调用会覆盖前一个值。
func (r *Reporter) SetLargeReporter(lr *LargeReporter) {
	r.largeMu.Lock()
	r.large = lr
	r.largeMu.Unlock()
}

// Report 向后端发送数据。
//
// 大小阈值：不超过 fragmentSize（64KB）的载荷走可靠的小数据通道
// （DATA_SMALL + 重试/ACK）。更大的载荷走通过 SetLargeReporter 接入
// 的 LargeReporter（拉取协议 0x10-0x17）；若未配置 LargeReporter，
// 超尺寸载荷会被拒绝并返回 ErrLargeReporterNotConfigured。
func (r *Reporter) Report(data []byte, taskID uint64) error {
	if len(data) <= fragmentSize {
		return r.reportSmall(data)
	}
	r.largeMu.Lock()
	lr := r.large
	r.largeMu.Unlock()
	if lr == nil {
		r.log.Warn("large-data report rejected: no LargeReporter configured",
			zap.Int("payload_size", len(data)),
			zap.Uint64("task_id", taskID))
		atomic.AddUint64(&r.metrics.dropTotal, 1)
		return ErrLargeReporterNotConfigured
	}
	// 这里复用调用方传入的 taskID 作为 data_id 以便观测；LargeReporter
	// 在协议层会自行分配自己的会话 task_id。
	return lr.Report(data, taskID, "")
}

func (r *Reporter) reportSmall(data []byte) error {
	seqID := NextSeqID()
	// 构造内层请求，带上 seq_id 以便 DataProxy 去重。
	req := &datapb.SmallDataRequest{
		Identity: &commonpb.AgentIdentity{AgentId: r.agentID},
		Payload:  data,
		SeqId:    seqID,
	}
	payload, err := proto.Marshal(req)
	if err != nil {
		return err
	}

	// 在发送之前先入待发队列，以便提前到达的 ACK 也能匹配上。
	now := time.Now()
	if evicted := r.pending.Enqueue(&PendingEntry{
		SeqID:       seqID,
		Payload:     payload,
		FirstSentAt: now,
		LastSentAt:  now,
		Attempts:    1,
	}); evicted != 0 {
		r.log.Warn("pending queue full, dropped oldest",
			zap.Uint64("evicted_seq_id", evicted))
	}

	frame := &protocol.Frame{
		Type:    protocol.TypeDataSmall,
		Version: protocol.ProtocolVersion,
		SeqID:   uint32(seqID), // 帧头使用低 32 位
		Payload: payload,
	}
	if err := r.conn.SendFrame(frame); err != nil {
		// 保留条目在队列中——一旦连接恢复，重试循环会再次拾起它。
		r.log.Warn("send small-data frame failed",
			zap.Uint64("seq_id", seqID), zap.Error(err))
		r.conn.TriggerReconnect("reporter_send_failed")
		return err
	}
	atomic.AddUint64(&r.metrics.sentTotal, 1)
	return nil
}

// HandleAck 处理 DATA_SMALL_RESP 帧。在连接器的入站帧调度器收到
// TypeDataSmallResp 类型的帧时调用本方法。
func (r *Reporter) HandleAck(frame *protocol.Frame) {
	ack := &datapb.SmallDataAck{}
	if err := proto.Unmarshal(frame.Payload, ack); err != nil {
		r.log.Warn("unmarshal SmallDataAck failed", zap.Error(err))
		return
	}
	if ack.Success {
		if r.pending.AckSuccess(ack.SeqId) {
			atomic.AddUint64(&r.metrics.ackSuccessTotal, 1)
		}
		return
	}
	// 失败 ACK：保留条目以便重试，但记录失败。
	r.pending.AckFail(ack.SeqId)
	atomic.AddUint64(&r.metrics.ackFailTotal, 1)
	r.log.Warn("small-data ack failure",
		zap.Uint64("seq_id", ack.SeqId), zap.String("err_msg", ack.ErrMsg))
}

// retryLoop 每秒唤醒一次，对到期的报文执行重传。
func (r *Reporter) retryLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.stopCh:
			return
		case now := <-ticker.C:
			due := r.pending.DueForRetry(now, retryBackoff)
			for _, e := range due {
				// 预算耗尽？丢弃。
				if e.Attempts >= 1+len(retryBackoff) {
					r.pending.Drop(e.SeqID)
					atomic.AddUint64(&r.metrics.dropTotal, 1)
					r.log.Warn("small-data retry budget exhausted, dropping",
						zap.Uint64("seq_id", e.SeqID),
						zap.Int("attempts", e.Attempts),
						zap.Int("payload_size", len(e.Payload)))
					continue
				}

				frame := &protocol.Frame{
					Type:    protocol.TypeDataSmall,
					Version: protocol.ProtocolVersion,
					SeqID:   uint32(e.SeqID),
					Payload: e.Payload,
				}
				if err := r.conn.SendFrame(frame); err != nil {
					r.log.Debug("retry send failed, will try again later",
						zap.Uint64("seq_id", e.SeqID), zap.Error(err))
					continue
				}
				r.pending.MarkRetried(e.SeqID, now)
				atomic.AddUint64(&r.metrics.retryTotal, 1)
				atomic.AddUint64(&r.metrics.sentTotal, 1)
			}
		}
	}
}

// metricsLoop 周期性输出上报器的指标快照。
func (r *Reporter) metricsLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.stopCh:
			return
		case <-ticker.C:
			r.log.Info("small-data metrics",
				zap.Uint64("sent_total", atomic.LoadUint64(&r.metrics.sentTotal)),
				zap.Uint64("ack_success_total", atomic.LoadUint64(&r.metrics.ackSuccessTotal)),
				zap.Uint64("ack_fail_total", atomic.LoadUint64(&r.metrics.ackFailTotal)),
				zap.Uint64("retry_total", atomic.LoadUint64(&r.metrics.retryTotal)),
				zap.Uint64("drop_total", atomic.LoadUint64(&r.metrics.dropTotal)),
				zap.Uint64("queue_drop_total", r.pending.DropOldestCount()),
				zap.Int("queue_depth", r.pending.Depth()),
			)
		}
	}
}
