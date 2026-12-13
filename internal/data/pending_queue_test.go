package data

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
)

// queueCaptureHandler 把日志行收进内存（断言水位 warn 事件用）。
type queueCaptureHandler struct {
	mu    sync.Mutex
	lines []string
}

func (h *queueCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *queueCaptureHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.lines = append(h.lines, r.Message)
	h.mu.Unlock()
	return nil
}

func (h *queueCaptureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *queueCaptureHandler) WithGroup(string) slog.Handler      { return h }

func (h *queueCaptureHandler) has(substr string) bool { return h.count(substr) > 0 }

func (h *queueCaptureHandler) count(substr string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, line := range h.lines {
		if strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

// newCaptureQueueLogger 返回 (捕获器, logx.Logger)。
func newCaptureQueueLogger() (*queueCaptureHandler, logx.Logger) {
	h := &queueCaptureHandler{}
	return h, logx.NewSlogLogger("queue-test", logx.WithHandler(h), logx.WithLevel(logx.LevelWarn))
}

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

// --- #42：容量口径、丢弃/驱逐计数、水位与保留期 ---

// TestPendingQueue_StatsShape 验证 Stats 快照的上限/占用/计数口径，
// 以及构造即自注册心跳统计源（#42：控制面随心跳可查询）。
func TestPendingQueue_StatsShape(t *testing.T) {
	q := NewPendingQueueWithLimits(PendingQueueLimits{MaxEntries: 10}, nil)
	t.Cleanup(func() { heartbeat.UnregisterStats(heartbeat.MechanismPendingQueue) })

	for i := 1; i <= 3; i++ {
		q.Enqueue(&PendingEntry{SeqID: uint64(i), Payload: []byte("x"), FirstSentAt: time.Now()})
	}
	st := q.Stats()
	if st.Mechanism != heartbeat.MechanismPendingQueue {
		t.Fatalf("mechanism = %q", st.Mechanism)
	}
	if st.LimitEntries != 10 || st.UsedEntries != 3 {
		t.Fatalf("limit=%d used=%d, want 10/3", st.LimitEntries, st.UsedEntries)
	}
	if st.DroppedTotal != 0 || st.EvictedTotal != 0 {
		t.Fatalf("dropped=%d evicted=%d, want 0/0", st.DroppedTotal, st.EvictedTotal)
	}
	if st.DroppedByType["small_data"] != 0 {
		t.Fatalf("dropped_by_type = %v", st.DroppedByType)
	}

	// 心跳快照里能查到 pending_queue。
	var found bool
	for _, s := range heartbeat.SnapshotStats() {
		if s.Mechanism == heartbeat.MechanismPendingQueue && s.LimitEntries == 10 {
			found = true
		}
	}
	if !found {
		t.Fatal("pending_queue not registered in heartbeat snapshot")
	}
}

// TestPendingQueue_EvictedVsDropped 验证两类计数的语义分离：
// 溢出腾位 → evicted；显式放弃（Drop，重试预算耗尽）→ dropped（#42）。
func TestPendingQueue_EvictedVsDropped(t *testing.T) {
	q := NewPendingQueue(2)
	for i := 1; i <= 3; i++ {
		q.Enqueue(&PendingEntry{SeqID: uint64(i), Payload: []byte("x"), FirstSentAt: time.Now()})
	}
	st := q.Stats()
	if st.EvictedTotal != 1 {
		t.Fatalf("evicted = %d, want 1 (overflow)", st.EvictedTotal)
	}
	if st.DroppedTotal != 0 {
		t.Fatalf("dropped = %d, want 0", st.DroppedTotal)
	}
	// 显式 Drop（如重试预算耗尽）计入 dropped。
	if !q.Drop(2) {
		t.Fatal("Drop(2) should remove existing entry")
	}
	st = q.Stats()
	if st.DroppedTotal != 1 {
		t.Fatalf("dropped = %d, want 1 (explicit drop)", st.DroppedTotal)
	}
	if st.EvictedTotal != 1 {
		t.Fatalf("evicted = %d, want 1 (unchanged)", st.EvictedTotal)
	}
}

// TestPendingQueue_Watermark 验证水位告警：深度达上限 80% 时 Stats 的
// watermark 置位（#42 验收）。
func TestPendingQueue_Watermark(t *testing.T) {
	q := NewPendingQueueWithLimits(PendingQueueLimits{MaxEntries: 10}, nil)
	for i := 1; i <= 7; i++ {
		q.Enqueue(&PendingEntry{SeqID: uint64(i), Payload: []byte("x"), FirstSentAt: time.Now()})
	}
	if q.Stats().Watermark {
		t.Fatal("watermark should be false at 70%")
	}
	q.Enqueue(&PendingEntry{SeqID: 8, Payload: []byte("x"), FirstSentAt: time.Now()})
	if !q.Stats().Watermark {
		t.Fatal("watermark should be true at 80%")
	}
	// ACK 掉一部分 → 回落清位。
	for i := 1; i <= 4; i++ {
		q.AckSuccess(uint64(i))
	}
	if q.Stats().Watermark {
		t.Fatal("watermark should clear below threshold")
	}
}

// TestPendingQueue_WatermarkWarnLog 验证水位跨越时打一次 warn 日志
// （edge-triggered：只在跨越时报，不刷屏）。
func TestPendingQueue_WatermarkWarnLog(t *testing.T) {
	cap, log := newCaptureQueueLogger()
	q := NewPendingQueueWithLimits(PendingQueueLimits{MaxEntries: 5}, log)
	for i := 1; i <= 3; i++ {
		q.Enqueue(&PendingEntry{SeqID: uint64(i), Payload: []byte("x"), FirstSentAt: time.Now()})
	}
	if cap.has("pending queue watermark reached") {
		t.Fatal("warn should not fire below threshold")
	}
	q.Enqueue(&PendingEntry{SeqID: 4, Payload: []byte("x"), FirstSentAt: time.Now()})
	if !cap.has("pending queue watermark reached") {
		t.Fatal("warn should fire at threshold")
	}
	// 回落再跨越：再打一次。
	for i := 1; i <= 4; i++ {
		q.AckSuccess(uint64(i))
	}
	for i := 10; i <= 13; i++ {
		q.Enqueue(&PendingEntry{SeqID: uint64(i), Payload: []byte("x"), FirstSentAt: time.Now()})
	}
	if n := cap.count("pending queue watermark reached"); n != 2 {
		t.Fatalf("warn count = %d, want 2 (edge-triggered per crossing)", n)
	}
}

// TestPendingQueue_RetentionDropsExpired 验证保留期：超过 retain_sec
// 的未确认条目在下一次 Enqueue 时被放弃并计入 dropped（#42 保留期口径）。
func TestPendingQueue_RetentionDropsExpired(t *testing.T) {
	q := NewPendingQueueWithLimits(PendingQueueLimits{MaxEntries: 10, RetainSec: 60}, nil)
	old := time.Now().Add(-2 * time.Minute)
	q.Enqueue(&PendingEntry{SeqID: 1, Payload: []byte("stale"), FirstSentAt: old, LastSentAt: old})
	if q.Depth() != 1 {
		t.Fatalf("depth = %d, want 1", q.Depth())
	}
	// 新条目入队触发保留期清扫。
	q.Enqueue(&PendingEntry{SeqID: 2, Payload: []byte("fresh"), FirstSentAt: time.Now()})
	st := q.Stats()
	if st.UsedEntries != 1 {
		t.Fatalf("used = %d, want 1 (stale swept)", st.UsedEntries)
	}
	if st.DroppedTotal != 1 {
		t.Fatalf("dropped = %d, want 1 (retention)", st.DroppedTotal)
	}
	if st.RetainSec != 60 {
		t.Fatalf("retain_sec = %d, want 60", st.RetainSec)
	}
}

// TestPendingQueue_NoRetainKeepsHistoryBehavior 验证 retain_sec=0（缺省）
// 不按时间淘汰——历史行为保持。
func TestPendingQueue_NoRetainKeepsHistoryBehavior(t *testing.T) {
	q := NewPendingQueue(10)
	stale := time.Now().Add(-24 * time.Hour)
	q.Enqueue(&PendingEntry{SeqID: 1, Payload: []byte("old"), FirstSentAt: stale, LastSentAt: stale})
	q.Enqueue(&PendingEntry{SeqID: 2, Payload: []byte("new"), FirstSentAt: time.Now()})
	if q.Depth() != 2 {
		t.Fatalf("depth = %d, want 2 (retain disabled)", q.Depth())
	}
	if q.Stats().DroppedTotal != 0 {
		t.Fatalf("dropped = %d, want 0", q.Stats().DroppedTotal)
	}
}
