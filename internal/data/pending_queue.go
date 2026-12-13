package data

import (
	"container/list"
	"sync"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
)

// PendingEntry 表示一个等待 ACK 的、传输中的小数据报文。
type PendingEntry struct {
	SeqID       uint64
	Payload     []byte
	FirstSentAt time.Time
	LastSentAt  time.Time
	Attempts    int // 已执行的（重）传次数（首次发送后为 1）。
}

// PendingQueue 是一个有界 LRU 队列，存放未确认的小数据报文。
// - 首次发送时入队（Enqueue）。
// - AckSuccess / Drop 删除条目。
// - 队列已满时驱逐最旧条目（drop-oldest 策略）。
// 并发安全。
//
// 容量与观测（manage-agent#42）：
//   - 上限由 persistence.pending_queue.max_entries 配置（缺省 1000，
//     与历史硬编码一致），保留期 retain_sec>0 时未确认条目超期即弃
//     （计入 dropped），0 = 不按时间淘汰（缺省，历史行为）。
//   - 溢出驱逐计入 evicted_total，显式放弃（Drop，如重试预算耗尽）
//     计入 dropped_total——两者分开上报，控制面能区分「腾位」与「真丢」。
//   - 水位：深度达上限的 watermark_percent（缺省 80%）时打一次 warn
//     日志并在心跳 persistence_stats / manage_agent_persistence_watermark
//     置位，回落后再跨越可再次告警。
type PendingQueue struct {
	mu               sync.Mutex
	max              int
	retain           time.Duration // 0 = 不按时间淘汰
	watermarkPercent int
	log              logx.Logger              // 可为 nil（无日志）
	order            *list.List               // 最旧在 Front，最新在 Back
	index            map[uint64]*list.Element // seq_id -> 链表元素
	dropOld          uint64                   // 驱逐（腾位）计数 → evicted_total
	drop             uint64                   // 显式放弃/超期计数 → dropped_total
	warned           bool                     // 水位 warn 已打过
}

// PendingQueueLimits 是队列的容量、保留期与水位配置（#42）。
type PendingQueueLimits struct {
	// MaxEntries 条数上限；<=0 取缺省 1000（与历史硬编码一致）。
	MaxEntries int
	// RetainSec 保留期（秒）；0 = 不按时间淘汰（缺省，历史行为）。
	RetainSec int
	// WatermarkPercent 水位告警阈值（%）；<=0 取 80。
	WatermarkPercent int
}

// defaultPendingMax 是历史上 NewPendingQueue 硬编码的上限。
const defaultPendingMax = 1000

// NewPendingQueue 创建一个最多容纳 max 个条目的队列（缺省限制）。
func NewPendingQueue(max int) *PendingQueue {
	return NewPendingQueueWithLimits(PendingQueueLimits{MaxEntries: max}, nil)
}

// NewPendingQueueWithLimits 按显式限制创建队列（#42）；log 可为 nil。
// 构造后自注册心跳统计源，控制面即可查询其容量与丢弃计数。
func NewPendingQueueWithLimits(lim PendingQueueLimits, log logx.Logger) *PendingQueue {
	if lim.MaxEntries <= 0 {
		lim.MaxEntries = defaultPendingMax
	}
	if lim.WatermarkPercent <= 0 || lim.WatermarkPercent > 100 {
		lim.WatermarkPercent = heartbeat.DefaultWatermarkPercent
	}
	q := &PendingQueue{
		max:              lim.MaxEntries,
		retain:           time.Duration(lim.RetainSec) * time.Second,
		watermarkPercent: lim.WatermarkPercent,
		log:              log,
		order:            list.New(),
		index:            make(map[uint64]*list.Element),
	}
	heartbeat.RegisterStats(heartbeat.MechanismPendingQueue, q.Stats)
	return q
}

// Enqueue 插入一个条目。若队列已满，最旧的条目会被驱逐，并通过
// evictedSeqID 返回其 seq_id（0 表示未发生驱逐）。
func (q *PendingQueue) Enqueue(e *PendingEntry) (evictedSeqID uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()

	// 保留期清理（retain>0）：超期未确认条目直接放弃，计入 dropped。
	if q.retain > 0 {
		q.expireLocked(time.Now())
	}

	if existing, ok := q.index[e.SeqID]; ok {
		// 同一 seq_id 已存在 → 刷新 LastSentAt 并移到队尾。
		existing.Value = e
		q.order.MoveToBack(existing)
		return 0
	}

	if q.order.Len() >= q.max {
		front := q.order.Front()
		if front != nil {
			victim := front.Value.(*PendingEntry)
			evictedSeqID = victim.SeqID
			q.order.Remove(front)
			delete(q.index, victim.SeqID)
			q.dropOld++
		}
	}

	elem := q.order.PushBack(e)
	q.index[e.SeqID] = elem
	q.updateWatermarkLocked()
	return evictedSeqID
}

// expireLocked 清除 FirstSentAt 超过保留期的条目（计入 dropped）。
func (q *PendingQueue) expireLocked(now time.Time) {
	cutoff := now.Add(-q.retain)
	for elem := q.order.Front(); elem != nil; {
		next := elem.Next()
		entry := elem.Value.(*PendingEntry)
		if entry.FirstSentAt.After(cutoff) {
			// 链表按活跃度排布，不保证时间有序，继续扫。
			elem = next
			continue
		}
		q.order.Remove(elem)
		delete(q.index, entry.SeqID)
		q.drop++
		if q.log != nil {
			q.log.Warn("pending entry expired by retain policy",
				"seq_id", entry.SeqID, "retain", q.retain, "dropped_total", q.drop)
		}
		elem = next
	}
}

// updateWatermarkLocked 更新水位告警态（跨越阈值时打一次 warn）。
func (q *PendingQueue) updateWatermarkLocked() {
	hit := heartbeat.WatermarkHit(int64(q.order.Len()), int64(q.max), q.watermarkPercent)
	if hit && !q.warned {
		q.warned = true
		if q.log != nil {
			q.log.Warn("pending queue watermark reached",
				"depth", q.order.Len(), "max", q.max,
				"percent", q.watermarkPercent)
		}
	}
	if !hit {
		q.warned = false
	}
}

// AckSuccess 在条目存在时移除 seqID 对应的条目，并返回 true。
func (q *PendingQueue) AckSuccess(seqID uint64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if elem, ok := q.index[seqID]; ok {
		q.order.Remove(elem)
		delete(q.index, seqID)
		return true
	}
	return false
}

// AckFail 保留条目在队列中，但允许调用方记录一个原因。
// 条目存在时返回 true。下一次重传由重试调度器负责。
func (q *PendingQueue) AckFail(seqID uint64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	_, ok := q.index[seqID]
	return ok
}

// Drop 直接移除条目（例如重试预算耗尽后），计入 dropped_total——
// 这是数据真正被放弃，与容量腾位（evicted）语义不同。
func (q *PendingQueue) Drop(seqID uint64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if elem, ok := q.index[seqID]; ok {
		q.order.Remove(elem)
		delete(q.index, seqID)
		q.drop++
		return true
	}
	return false
}

// Depth 返回当前条目数。
func (q *PendingQueue) Depth() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.order.Len()
}

// Max 返回配置的条数上限（观测用）。
func (q *PendingQueue) Max() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.max
}

// DropOldestCount 返回 drop-oldest 驱逐的累计计数（= evicted_total）。
func (q *PendingQueue) DropOldestCount() uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.dropOld
}

// DroppedCount 返回显式放弃/超期的累计计数（= dropped_total）。
func (q *PendingQueue) DroppedCount() uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.drop
}

// Stats 返回观测快照（心跳 persistence_stats 与 /metrics 共用）。
func (q *PendingQueue) Stats() heartbeat.MechanismStats {
	q.mu.Lock()
	defer q.mu.Unlock()
	hit := heartbeat.WatermarkHit(int64(q.order.Len()), int64(q.max), q.watermarkPercent)
	var retain int64
	if q.retain > 0 {
		retain = int64(q.retain / time.Second)
	}
	return heartbeat.MechanismStats{
		Mechanism:     heartbeat.MechanismPendingQueue,
		LimitEntries:  int64(q.max),
		UsedEntries:   int64(q.order.Len()),
		DroppedTotal:  int64(q.drop),
		EvictedTotal:  int64(q.dropOld),
		DroppedByType: map[string]int64{"small_data": int64(q.drop)},
		EvictedByType: map[string]int64{"small_data": int64(q.dropOld)},
		Watermark:     hit,
		RetainSec:     retain,
	}
}

// DueForRetry 返回下一次重试时间不晚于 now 的条目快照，schedule 是退避
// 时间表（schedule[0] 是首次发送之后的等待时长，schedule[1] 是首次重试
// 之后的等待时长，依此类推）。条目的 Attempts 字段决定查询 schedule
// 的下标。返回的是条目的拷贝，调用方可以在不持有队列锁的情况下安全
// 迭代。调用方仍负责对每个到期条目执行 Send + MarkRetried。
func (q *PendingQueue) DueForRetry(now time.Time, schedule []time.Duration) []PendingEntry {
	q.mu.Lock()
	defer q.mu.Unlock()
	var due []PendingEntry
	for e := q.order.Front(); e != nil; e = e.Next() {
		entry := e.Value.(*PendingEntry)
		idx := entry.Attempts - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(schedule) {
			continue // 预算耗尽——调用方应单独 Drop
		}
		nextAt := entry.LastSentAt.Add(schedule[idx])
		if !now.Before(nextAt) {
			due = append(due, *entry)
		}
	}
	return due
}

// MarkRetried 增加 seqID 的 Attempts 并更新 LastSentAt。
// 若条目仍然存在（即在 DueForRetry 与本次调用之间未被 ACK）返回 true。
func (q *PendingQueue) MarkRetried(seqID uint64, at time.Time) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if elem, ok := q.index[seqID]; ok {
		entry := elem.Value.(*PendingEntry)
		entry.Attempts++
		entry.LastSentAt = at
		return true
	}
	return false
}
