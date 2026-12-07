// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package data

import (
	"container/list"
	"sync"
	"time"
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
type PendingQueue struct {
	mu      sync.Mutex
	max     int
	order   *list.List               // 最旧在 Front，最新在 Back
	index   map[uint64]*list.Element // seq_id -> 链表元素
	dropOld uint64
}

// NewPendingQueue 创建一个最多容纳 max 个条目的队列。
func NewPendingQueue(max int) *PendingQueue {
	if max <= 0 {
		max = 1
	}
	return &PendingQueue{
		max:   max,
		order: list.New(),
		index: make(map[uint64]*list.Element),
	}
}

// Enqueue 插入一个条目。若队列已满，最旧的条目会被驱逐，并通过
// evictedSeqID 返回其 seq_id（0 表示未发生驱逐）。
func (q *PendingQueue) Enqueue(e *PendingEntry) (evictedSeqID uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()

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
	return evictedSeqID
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

// Drop 直接移除条目（例如重试预算耗尽后）。
func (q *PendingQueue) Drop(seqID uint64) bool {
	return q.AckSuccess(seqID)
}

// Depth 返回当前条目数。
func (q *PendingQueue) Depth() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.order.Len()
}

// DropOldestCount 返回 drop-oldest 驱逐的累计计数。
func (q *PendingQueue) DropOldestCount() uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.dropOld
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
