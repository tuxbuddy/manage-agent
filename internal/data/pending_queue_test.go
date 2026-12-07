// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package data

import (
	"testing"
	"time"
)

func TestPendingQueue_CapacityAndDropOldest(t *testing.T) {
	q := NewPendingQueue(3)
	for i := 1; i <= 3; i++ {
		q.Enqueue(&PendingEntry{SeqID: uint64(i), LastSentAt: time.Now(), Attempts: 1})
	}
	// 下一次 Enqueue 应当驱逐 seq=1（最旧条目）。
	evicted := q.Enqueue(&PendingEntry{SeqID: 4, LastSentAt: time.Now(), Attempts: 1})
	if evicted != 1 {
		t.Fatalf("evicted = %d, want 1", evicted)
	}
	if q.Depth() != 3 {
		t.Fatalf("depth = %d, want 3", q.Depth())
	}
	if q.DropOldestCount() != 1 {
		t.Fatalf("drop count = %d, want 1", q.DropOldestCount())
	}
}

func TestPendingQueue_AckSuccessRemoves(t *testing.T) {
	q := NewPendingQueue(10)
	q.Enqueue(&PendingEntry{SeqID: 42, LastSentAt: time.Now(), Attempts: 1})
	if !q.AckSuccess(42) {
		t.Fatalf("AckSuccess(42) = false, want true")
	}
	if q.Depth() != 0 {
		t.Fatalf("depth = %d, want 0", q.Depth())
	}
	if q.AckSuccess(42) {
		t.Fatalf("second AckSuccess should return false")
	}
}

func TestPendingQueue_DueForRetryRespectsBackoff(t *testing.T) {
	q := NewPendingQueue(10)
	t0 := time.Unix(1000, 0)
	q.Enqueue(&PendingEntry{SeqID: 1, LastSentAt: t0, Attempts: 1})

	schedule := []time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second, 135 * time.Second}

	// t0+4s 时还未到期。
	if due := q.DueForRetry(t0.Add(4*time.Second), schedule); len(due) != 0 {
		t.Fatalf("expected 0 due at +4s, got %d", len(due))
	}
	// t0+5s 整点到期。
	if due := q.DueForRetry(t0.Add(5*time.Second), schedule); len(due) != 1 || due[0].SeqID != 1 {
		t.Fatalf("expected 1 due at +5s, got %+v", due)
	}
}

func TestPendingQueue_BudgetExhaustionSkipsFromDue(t *testing.T) {
	q := NewPendingQueue(10)
	t0 := time.Unix(1000, 0)
	// Attempts=5 表示已经发送了 5 次，而 schedule 只有 4 项 → 重试预算已耗尽。
	q.Enqueue(&PendingEntry{SeqID: 7, LastSentAt: t0, Attempts: 5})
	schedule := []time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second, 135 * time.Second}
	if due := q.DueForRetry(t0.Add(10*time.Minute), schedule); len(due) != 0 {
		t.Fatalf("exhausted entry must not appear in DueForRetry, got %d", len(due))
	}
}

func TestPendingQueue_MarkRetriedIncrementsAttempts(t *testing.T) {
	q := NewPendingQueue(10)
	t0 := time.Unix(1000, 0)
	q.Enqueue(&PendingEntry{SeqID: 1, LastSentAt: t0, Attempts: 1})
	if !q.MarkRetried(1, t0.Add(5*time.Second)) {
		t.Fatalf("MarkRetried should succeed")
	}
	schedule := []time.Duration{5 * time.Second, 15 * time.Second}
	// MarkRetried 把 attempts 提升到 2，nextAt = LastSentAt(t0+5s) +
	// schedule[1](15s) = t0+20s；因此 +10s 时不应到期。
	if due := q.DueForRetry(t0.Add(10*time.Second), schedule); len(due) != 0 {
		t.Fatalf("expected 0 due at +10s after MarkRetried, got %d", len(due))
	}
	if due := q.DueForRetry(t0.Add(20*time.Second), schedule); len(due) != 1 {
		t.Fatalf("expected 1 due at +20s after MarkRetried, got %d", len(due))
	}
}

func TestNextSeqID_NonZeroAndMonotonic(t *testing.T) {
	a := NextSeqID()
	if a == 0 {
		t.Fatalf("NextSeqID returned 0")
	}
	time.Sleep(2 * time.Millisecond)
	b := NextSeqID()
	if b <= a {
		t.Fatalf("NextSeqID not monotonic across ms boundary: a=%d, b=%d", a, b)
	}
}
