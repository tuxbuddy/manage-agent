package outbox

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync/atomic"
	"time"

	"github.com/oekit/concurrency/retry"
	"github.com/oekit/logx"
	"github.com/oekit/pkg/timex"
)

const (
	defaultReplayInterval = 5 * time.Second
	minReplayInterval     = 2 * time.Second
	defaultBatch          = 50
	backoffBase           = 2 * time.Second
	backoffMax            = time.Hour
	defaultLeaseGrace     = 30 * time.Second
)

// SenderFunc 投递一条 Outbox 条目到控制面。返回 nil 表示控制面确认收到
// （HTTP 2xx），条目将被标记 acked。
type SenderFunc func(ctx context.Context, e Entry) error

// Backoff 计算第 attempt 次失败后的补发延迟：base * 2^(attempt-1)，封顶
// max，并带 ±20% 抖动避免恢复瞬间打爆控制面。导出以便测试与调用方复用。
func Backoff(attempt int, base, max time.Duration) time.Duration {
	if base <= 0 {
		base = backoffBase
	}
	if max <= 0 {
		max = backoffMax
	}
	d := retry.SaturatedBackoff(base, max, attempt)
	// ±20% 抖动 = [0.8d, 1.2d)：基线 0.8d 加 [0, 0.4d) 的饱和抖动。
	return timex.AddJitter(d*8/10, int64(d*4/10))
}

// Dispatcher 周期性补发 pending 条目。生产环境每个 agent 一个实例，
// 在 HTTP 上报循环里以独立 goroutine 运行（ctx 取消即退出）。
type Dispatcher struct {
	store    *Store
	senders  map[string]SenderFunc
	interval time.Duration
	batch    int
	log      logx.Logger

	// 补发累计计数（拉取式指标用；只增不减，无锁读取）。
	replaySent   atomic.Int64
	replayFailed atomic.Int64
}

// DispatcherStats 是补发循环的累计计数快照。
type DispatcherStats struct {
	Sent   int64
	Failed int64
}

// Stats 返回累计补发计数（本地指标面拉取式采集）。
func (d *Dispatcher) Stats() DispatcherStats {
	return DispatcherStats{Sent: d.replaySent.Load(), Failed: d.replayFailed.Load()}
}

// NewDispatcher 构造补发器。senders 按 kind 分发（command/ops）；缺
// sender 的 kind 的条目会被跳过并告警。
func NewDispatcher(store *Store, senders map[string]SenderFunc, log logx.Logger) *Dispatcher {
	if log == nil {
		log = logx.Nop()
	}
	return &Dispatcher{
		store:    store,
		senders:  senders,
		interval: defaultReplayInterval,
		batch:    defaultBatch,
		log:      log,
	}
}

// SetInterval 调整补发周期（测试用；生产走默认 5s）。
func (d *Dispatcher) SetInterval(v time.Duration) {
	if v < minReplayInterval {
		v = minReplayInterval
	}
	d.interval = v
}

// Run 周期执行补发与容量治理，直到 ctx 取消。
func (d *Dispatcher) Run(ctx context.Context) {
	d.ReplayOnce(ctx) // 启动立即补发一轮：进程重启后的积压不等到第一个 tick
	ticker := time.NewTicker(d.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.ReplayOnce(ctx)
		}
	}
}

// ReplayOnce 执行一轮补发：容量治理 → 取到期条目 → 逐条投递。
// 返回 (成功数, 失败数)。单条失败不阻塞其余条目。
func (d *Dispatcher) ReplayOnce(ctx context.Context) (sent, failed int) {
	defer func() {
		d.replaySent.Add(int64(sent))
		d.replayFailed.Add(int64(failed))
	}()
	now := time.Now().Unix()
	if _, _, err := d.store.EnforceLimits(now); err != nil && ctx.Err() == nil {
		d.log.Warn("outbox limit enforcement failed", logx.ErrKey, err)
	}
	entries, err := d.store.DuePending(now, d.batch)
	if err != nil {
		if ctx.Err() == nil {
			d.log.Warn("outbox replay query failed", logx.ErrKey, err)
		}
		return 0, 0
	}
	// 稳定顺序投递（DuePending 已按 id ASC，这里再保险一次）。
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	for _, e := range entries {
		if ctx.Err() != nil {
			return sent, failed
		}
		send, ok := d.senders[e.Kind]
		if !ok {
			d.log.Warn("outbox entry has no sender; skipping",
				"id", e.ID, "kind", e.Kind)
			failed++
			continue
		}
		if err := send(ctx, e); err != nil {
			next := time.Now().Add(Backoff(e.Attempts+1, backoffBase, backoffMax))
			if markErr := d.store.MarkFailed(e.ID, next); markErr != nil && ctx.Err() == nil {
				d.log.Warn("outbox mark failed", "id", e.ID, logx.ErrKey, markErr)
			}
			failed++
			if ctx.Err() == nil {
				d.log.Warn("outbox replay send failed",
					"id", e.ID, "kind", e.Kind, "task_id", e.TaskID,
					"attempt_no", e.Attempts+1, "next_retry", next.Format(time.RFC3339),
					logx.ErrKey, err)
			}
			continue
		}
		if err := d.store.MarkAcked(e.ID); err != nil && ctx.Err() == nil {
			d.log.Warn("outbox mark acked failed (control plane already has the result)",
				"id", e.ID, logx.ErrKey, err)
		}
		sent++
	}
	if sent > 0 && ctx.Err() == nil {
		d.log.Info("outbox replay delivered pending results", "sent", sent, "failed", failed)
	}
	return sent, failed
}

// SendWithOutbox 是 worker 侧的「持久化 + 立即投递」公共路径：
//
//  1. 同任务已有 pending 结果 → 不重复执行副作用（防重复变更），把存量
//     结果提前补发并返回 ErrDuplicate；
//  2. 入队（幂等去重键）；
//  3. 立即带短重试投递 attempts 次；成功 → MarkAcked；
//  4. 全部失败 → MarkFailed 排期，Dispatcher 接管慢速补发；
//  5. 落盘失败（磁盘满等）→ 退化为旧行为：直接投递尽力而为，并打错误日志。
//
// deliver 由调用方实现真正的「投递 + 内部重试」，返回 nil 即控制面确认收到。
func SendWithOutbox(ctx context.Context, st *Store, kind, taskID string,
	refID, agentID uint64, fencingToken string, payload []byte,
	deliver func(ctx context.Context, e Entry) error, log logx.Logger,
) error {
	if existing, found, err := st.FindPending(kind, taskID); err == nil && found {
		log.Warn("task already has an unreported result; skipping re-execution",
			"kind", kind, "task_id", taskID, "outbox_id", existing.ID)
		_ = st.RequeueNow(existing.ID)
		return ErrDuplicate
	}
	entry, enqueued, err := st.Enqueue(kind, taskID, refID, agentID, 0, fencingToken, payload)
	if err != nil {
		log.Error("outbox persist failed; falling back to best-effort direct send",
			"kind", kind, "task_id", taskID, logx.ErrKey, err)
		if errors.Is(err, ErrFull) {
			return err
		}
		return deliver(ctx, Entry{Kind: kind, TaskID: taskID, RefID: refID, AgentID: agentID})
	}
	_ = enqueued // false = 命中去重键的存量条目，继续投递它（内容一致）
	if err := deliver(ctx, entry); err != nil {
		if markErr := st.MarkFailed(entry.ID,
			time.Now().Add(Backoff(entry.Attempts+1, backoffBase, backoffMax))); markErr != nil {
			log.Warn("outbox mark failed", "id", entry.ID, logx.ErrKey, markErr)
		}
		return err
	}
	if err := st.MarkAcked(entry.ID); err != nil {
		log.Warn("outbox mark acked failed", "id", entry.ID, logx.ErrKey, err)
	}
	return nil
}

// ErrDuplicate 表示该任务已有未投递结果，本次触发被跳过（防重复执行）。
var ErrDuplicate = fmt.Errorf("outbox: duplicate unreported result for task")
