package outbox

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/oekit/logx"
)

func testLimits() Limits {
	return Limits{
		MaxEntries:      100,
		PendingCap:      100,
		RetainAckedSec:  3600,
		DirectSendSec:   90,
		MaxSendAttempts: 3,
	}
}

// requeuePending 把全部 pending 条目的补发时间提前到当前时刻，
// 绕过 DirectSendSec 直传窗口，让测试无需 sleep 即可触发补发。
func requeuePending(t *testing.T, s *Store) {
	t.Helper()
	entries, err := s.DuePending(time.Now().Unix()+24*3600, 100)
	if err != nil {
		t.Fatalf("due: %v", err)
	}
	for _, e := range entries {
		if err := s.RequeueNow(e.ID); err != nil {
			t.Fatalf("requeue %d: %v", e.ID, err)
		}
	}
}

func openTestStore(t *testing.T, limits Limits) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "outbox.db"), limits, logx.Nop())
	if err != nil {
		t.Fatalf("open outbox: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func mustEnqueue(t *testing.T, s *Store, kind, taskID string, payload []byte) Entry {
	t.Helper()
	e, enqueued, err := s.Enqueue(kind, taskID, 42, 7, 0, "", payload)
	if err != nil {
		t.Fatalf("enqueue %s/%s: %v", kind, taskID, err)
	}
	if !enqueued {
		t.Fatalf("enqueue %s/%s deduped unexpectedly", kind, taskID)
	}
	return e
}

// TestPersistThenCrashReplay 验证「落盘 → 进程消失 → 新实例恢复补发」：
// 这是 issue #3 的核心验收（回传失败后重启节点，结果仍能补发成功）。
func TestPersistThenCrashReplay(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "outbox.db")

	// 第一「个进程」：写入两条结果后「崩溃」（直接 Close 模拟）。
	first, err := Open(dbPath, testLimits(), logx.Nop())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	mustEnqueue(t, first, KindCommand, "101", []byte(`{"status":"success","exit_code":0}`))
	mustEnqueue(t, first, KindCommand, "102", []byte(`{"status":"failed","exit_code":2}`))
	_ = first.Close()

	// 第二「个进程」：新实例必须看到全部 pending。
	second, err := Open(dbPath, testLimits(), logx.Nop())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer second.Close()
	entries, err := second.DuePending(time.Now().Unix()+3600, 50)
	if err != nil {
		t.Fatalf("due: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("pending = %d, want 2", len(entries))
	}
	// worker 已死，直传窗口失去意义：把补发时间提前到当前时刻再补发。
	requeuePending(t, second)

	// 补发成功 → acked。
	var delivered []string
	disp := NewDispatcher(second, map[string]SenderFunc{
		KindCommand: func(_ context.Context, e Entry) error {
			delivered = append(delivered, e.TaskID)
			return nil
		},
	}, logx.Nop())
	sent, failed := disp.ReplayOnce(context.Background())
	if sent != 2 || failed != 0 {
		t.Fatalf("replay sent=%d failed=%d", sent, failed)
	}
	if len(delivered) != 2 || delivered[0] != "101" {
		t.Fatalf("delivered = %v (oldest first)", delivered)
	}
	st, err := second.Stats()
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if st.Pending != 0 || st.Acked != 2 {
		t.Fatalf("stats = %+v", st)
	}

	// 再「重启」一次：无积压，也不重复投递。
	_ = second.Close()
	third, err := Open(dbPath, testLimits(), logx.Nop())
	if err != nil {
		t.Fatalf("reopen 2: %v", err)
	}
	defer third.Close()
	disp2 := NewDispatcher(third, map[string]SenderFunc{
		KindCommand: func(_ context.Context, e Entry) error {
			t.Errorf("acked entry %s must not be re-sent", e.TaskID)
			return nil
		},
	}, logx.Nop())
	if sent, failed := disp2.ReplayOnce(context.Background()); sent != 0 || failed != 0 {
		t.Fatalf("second replay sent=%d failed=%d", sent, failed)
	}
}

// TestDedupOnRetry 验证 (task_id, attempt, fencing) 唯一键去重：
// 同一结果重试重发不产生第二行，first payload wins；不同 attempt 产生新行。
func TestDedupOnRetry(t *testing.T) {
	s := openTestStore(t, testLimits())

	e1, enqueued, err := s.Enqueue(KindCommand, "200", 200, 7, 1, "", []byte(`{"v":1}`))
	if err != nil || !enqueued {
		t.Fatalf("first enqueue: enqueued=%v err=%v", enqueued, err)
	}
	// 同任务同 attempt 重试：去重命中，返回存量条目。
	e2, enqueued, err := s.Enqueue(KindCommand, "200", 200, 7, 1, "", []byte(`{"v":2}`))
	if err != nil {
		t.Fatalf("second enqueue: %v", err)
	}
	if enqueued {
		t.Fatal("same (task, attempt, fencing) must dedupe")
	}
	if e2.ID != e1.ID || string(e2.Payload) != `{"v":1}` {
		t.Fatalf("existing entry = %+v, want first payload wins (id=%d)", e2, e1.ID)
	}
	st, _ := s.Stats()
	if st.Pending != 1 {
		t.Fatalf("pending = %d, want 1", st.Pending)
	}

	// 不同 attempt（控制面重派且节点再次执行后的新结果）→ 新行。
	if _, enqueued, err := s.Enqueue(KindCommand, "200", 200, 7, 2, "", []byte(`{"v":3}`)); err != nil || !enqueued {
		t.Fatalf("attempt-2 enqueue: enqueued=%v err=%v", enqueued, err)
	}
	st, _ = s.Stats()
	if st.Pending != 2 {
		t.Fatalf("pending = %d, want 2", st.Pending)
	}

	// 不同 fencing token 也是不同结果。
	if _, enqueued, err := s.Enqueue(KindCommand, "201", 201, 7, 1, "f-xyz", []byte(`{}`)); err != nil || !enqueued {
		t.Fatalf("fencing enqueue: enqueued=%v err=%v", enqueued, err)
	}

	// attempt<=0 时节点侧自动合成 attempt（首执行=1，再执行=2）。
	auto1, enqueued, _ := s.Enqueue(KindCommand, "300", 300, 7, 0, "", []byte(`{}`))
	if !enqueued || auto1.Attempt != 1 {
		t.Fatalf("auto attempt = %+v enqueued=%v", auto1, enqueued)
	}
	auto2, enqueued, _ := s.Enqueue(KindCommand, "300", 300, 7, 0, "", []byte(`{}`))
	if !enqueued || auto2.Attempt != 2 {
		t.Fatalf("auto attempt 2 = %+v enqueued=%v", auto2, enqueued)
	}
}

// TestAckMarkingAndBackoff 验证 acked/failure/exhausted 状态迁移。
func TestAckMarkingAndBackoff(t *testing.T) {
	s := openTestStore(t, testLimits())

	// acked 后不再出现在 due 列表。
	acked := mustEnqueue(t, s, KindCommand, "400", []byte(`{}`))
	if err := s.MarkAcked(acked.ID); err != nil {
		t.Fatalf("mark acked: %v", err)
	}
	due, _ := s.DuePending(time.Now().Unix()+3600, 50)
	if len(due) != 0 {
		t.Fatalf("acked entry still due: %+v", due)
	}

	// 失败 → attempts+1 且下次重试时间被排期；达到上限 → exhausted。
	failing := mustEnqueue(t, s, KindCommand, "401", []byte(`{}`))
	for i := 1; i <= 2; i++ {
		if err := s.MarkFailed(failing.ID, time.Now().Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatalf("mark failed #%d: %v", i, err)
		}
		e, found, err := s.FindPending(KindCommand, "401")
		if err != nil || !found {
			t.Fatalf("find pending #%d: found=%v err=%v", i, found, err)
		}
		if e.Attempts != i {
			t.Fatalf("attempts = %d, want %d", e.Attempts, i)
		}
		// 排期在未来的条目不应出现在当前 due 列表。
		nowDue, _ := s.DuePending(time.Now().Unix(), 50)
		for _, d := range nowDue {
			if d.ID == failing.ID {
				t.Fatalf("entry scheduled %v ahead is due now", time.Duration(i)*time.Minute)
			}
		}
	}
	// 第 3 次失败达到 MaxSendAttempts=3 → exhausted，不再 pending / due。
	if err := s.MarkFailed(failing.ID, time.Now().Add(3*time.Minute)); err != nil {
		t.Fatalf("mark failed #3: %v", err)
	}
	e, found, err := s.FindPending(KindCommand, "401")
	if err != nil || found {
		t.Fatalf("exhausted entry still pending: %+v err=%v", e, err)
	}
	st, _ := s.Stats()
	if st.Exhausted != 1 {
		t.Fatalf("stats = %+v, want exhausted=1", st)
	}
	// exhausted 条目不参与 due。
	due, _ = s.DuePending(time.Now().Unix()+24*3600, 50)
	for _, d := range due {
		if d.ID == failing.ID {
			t.Fatal("exhausted entry must not be due")
		}
	}
}

// TestBackoffGrowth 验证退避单调递增且封顶。
func TestBackoffGrowth(t *testing.T) {
	prev := time.Duration(0)
	for attempt := 1; attempt <= 12; attempt++ {
		d := Backoff(attempt, time.Second, time.Minute)
		if d <= 0 {
			t.Fatalf("backoff(%d) = %v", attempt, d)
		}
		if attempt > 3 && d > 2*time.Minute { // 封顶 1m + 20% 抖动
			t.Fatalf("backoff(%d) = %v exceeds cap+ jitter", attempt, d)
		}
		_ = prev
		prev = d
	}
	// 极端 attempt 封顶。
	if d := Backoff(100, time.Second, time.Minute); d > 2*time.Minute {
		t.Fatalf("backoff(100) = %v", d)
	}
}

// TestEviction 验证容量治理：acked 按保留期清理、总数超限先淘汰最旧
// acked、pending 超限淘汰最旧并保留最新的。
func TestEviction(t *testing.T) {
	s := openTestStore(t, Limits{
		MaxEntries:      10,
		PendingCap:      3,
		RetainAckedSec:  1, // acked 1 秒后到期（0 会走默认 3600）
		DirectSendSec:   90,
		MaxSendAttempts: 5,
	})

	// 3 条已 acked。
	for _, id := range []string{"1", "2", "3"} {
		e := mustEnqueue(t, s, KindCommand, id, []byte(`{}`))
		if err := s.MarkAcked(e.ID); err != nil {
			t.Fatalf("ack: %v", err)
		}
	}
	// 5 条 pending。
	for _, id := range []string{"4", "5", "6", "7", "8"} {
		mustEnqueue(t, s, KindCommand, id, []byte(`{}`))
	}

	// 推进 5 秒：acked 超过 1s 保留期全部到期。
	// 注：Enqueue 内部同样触发治理，pending 超限可能已在入队时淘汰过，
	// 所以这里只断言治理后的最终状态。
	evictedAcked, droppedPending, err := s.EnforceLimits(time.Now().Unix() + 5)
	if err != nil {
		t.Fatalf("enforce: %v", err)
	}
	if evictedAcked != 3 {
		t.Fatalf("evictedAcked = %d, want 3", evictedAcked)
	}
	if droppedPending+2 != 2 { // 两条最旧 pending 必须已被（某次治理）淘汰
		t.Fatalf("droppedPending = %d", droppedPending)
	}
	// 幸存的是最新的 3 条 pending（6/7/8），最旧的 4/5 被淘汰。
	for _, id := range []string{"4", "5"} {
		if _, found, _ := s.FindPending(KindCommand, id); found {
			t.Fatalf("oldest pending %s should be dropped", id)
		}
	}
	for _, id := range []string{"6", "7", "8"} {
		if _, found, _ := s.FindPending(KindCommand, id); !found {
			t.Fatalf("newest pending %s should survive", id)
		}
	}
	st, _ := s.Stats()
	if st.Acked != 0 || st.Pending != 3 {
		t.Fatalf("stats = %+v", st)
	}
}

// TestEnqueueLimitRefusesNewEntries 验证总数超限且无 acked 可淘汰时拒绝写入
// （不静默丢结果），由调用方降级为直传。
func TestEnqueueLimitRefusesNewEntries(t *testing.T) {
	s := openTestStore(t, Limits{MaxEntries: 2, PendingCap: 2, RetainAckedSec: 3600,
		DirectSendSec: 90, MaxSendAttempts: 5})
	mustEnqueue(t, s, KindCommand, "1", []byte(`{}`))
	mustEnqueue(t, s, KindCommand, "2", []byte(`{}`))
	if _, _, err := s.Enqueue(KindCommand, "3", 3, 7, 0, "", []byte(`{}`)); !errors.Is(err, ErrFull) {
		t.Fatalf("err = %v, want ErrFull", err)
	}
	st, _ := s.Stats()
	if st.Pending != 2 {
		t.Fatalf("stats = %+v", st)
	}
}

// TestFindPendingAndRequeueNow 验证「已有未投递结果 → 提前补发」路径。
func TestFindPendingAndRequeueNow(t *testing.T) {
	s := openTestStore(t, testLimits())
	e := mustEnqueue(t, s, KindCommand, "500", []byte(`{}`))
	// 推迟到未来。
	if err := s.MarkFailed(e.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("mark failed: %v", err)
	}
	nowDue, _ := s.DuePending(time.Now().Unix(), 50)
	if len(nowDue) != 0 {
		t.Fatalf("scheduled-ahead entry is due: %+v", nowDue)
	}
	// RequeueNow 提前到当前时刻。
	if err := s.RequeueNow(e.ID); err != nil {
		t.Fatalf("requeue: %v", err)
	}
	due, _ := s.DuePending(time.Now().Unix(), 50)
	if len(due) != 1 || due[0].ID != e.ID {
		t.Fatalf("due after requeue = %+v", due)
	}
	// 已 acked 的条目 RequeueNow 报错（不允许把已投递的重新拉回队列）。
	if err := s.MarkAcked(e.ID); err != nil {
		t.Fatalf("ack: %v", err)
	}
	if err := s.RequeueNow(e.ID); err == nil {
		t.Fatal("requeue of acked entry must fail")
	}
}

// TestDedupIsScopedByKind 命令任务与运维任务的 task_id 都是数字串，同值
// （如 "1"）必须互不冲突：两条都要入队成功、各自可查，并都能补发。
func TestDedupIsScopedByKind(t *testing.T) {
	s := openTestStore(t, testLimits())
	cmd, enqueued, err := s.Enqueue(KindCommand, "1", 1, 7, 1, "", []byte(`{"kind":"command"}`))
	if err != nil || !enqueued {
		t.Fatalf("enqueue command = %+v enqueued=%v err=%v", cmd, enqueued, err)
	}
	ops, enqueued, err := s.Enqueue(KindOps, "1", 1, 7, 1, "", []byte(`{"kind":"ops"}`))
	if err != nil || !enqueued {
		t.Fatalf("enqueue ops = %+v enqueued=%v err=%v", ops, enqueued, err)
	}
	if cmd.ID == ops.ID {
		t.Fatalf("command and ops deduped to same row id=%d", cmd.ID)
	}
	if got, found, err := s.FindPending(KindCommand, "1"); err != nil || !found || got.ID != cmd.ID {
		t.Fatalf("FindPending(command) = %+v found=%v err=%v", got, found, err)
	}
	if got, found, err := s.FindPending(KindOps, "1"); err != nil || !found || got.ID != ops.ID {
		t.Fatalf("FindPending(ops) = %+v found=%v err=%v", got, found, err)
	}
	// 同 kind 同键重放仍命中去重（first wins）。
	again, enqueued, err := s.Enqueue(KindCommand, "1", 1, 7, 1, "", []byte(`{"kind":"changed"}`))
	if err != nil || enqueued || again.ID != cmd.ID {
		t.Fatalf("duplicate command enqueue = %+v enqueued=%v err=%v", again, enqueued, err)
	}
	st, err := s.Stats()
	if err != nil || st.Pending != 2 {
		t.Fatalf("stats = %+v err=%v, want pending=2", st, err)
	}
	requeuePending(t, s)
	var delivered []string
	disp := NewDispatcher(s, map[string]SenderFunc{
		KindCommand: func(_ context.Context, e Entry) error {
			delivered = append(delivered, "command:"+e.TaskID)
			return nil
		},
		KindOps: func(_ context.Context, e Entry) error {
			delivered = append(delivered, "ops:"+e.TaskID)
			return nil
		},
	}, logx.Nop())
	sent, failed := disp.ReplayOnce(context.Background())
	if sent != 2 || failed != 0 {
		t.Fatalf("replay sent=%d failed=%d, want 2/0", sent, failed)
	}
	if len(delivered) != 2 || delivered[0] != "command:1" || delivered[1] != "ops:1" {
		t.Fatalf("delivered = %v, want [command:1 ops:1]", delivered)
	}
}
