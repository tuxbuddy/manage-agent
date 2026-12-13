package outbox

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/oekit/logx"
)

// TestReplayOnceSkipsFutureEntries 验证补发只投递到期条目。
func TestReplayOnceSkipsFutureEntries(t *testing.T) {
	s := openTestStore(t, testLimits())
	due := mustEnqueue(t, s, KindCommand, "600", []byte(`{}`))
	requeuePending(t, s) // 让 due 条目立即到期

	future := mustEnqueue(t, s, KindCommand, "601", []byte(`{}`))
	if err := s.MarkFailed(future.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("schedule future: %v", err)
	}

	var sent []int64
	disp := NewDispatcher(s, map[string]SenderFunc{
		KindCommand: func(_ context.Context, e Entry) error {
			sent = append(sent, e.ID)
			return nil
		},
	}, logx.Nop())
	sentN, failed := disp.ReplayOnce(context.Background())
	if sentN != 1 || failed != 0 || len(sent) != 1 || sent[0] != due.ID {
		t.Fatalf("sent=%d failed=%d ids=%v (want only %d)", sentN, failed, sent, due.ID)
	}
}

// TestReplayOnceFailureBacksOff 验证投递失败 → 排期退避，不无限连发；
// 达到 MaxSendAttempts 后 exhausted。
func TestReplayOnceFailureBacksOff(t *testing.T) {
	s := openTestStore(t, testLimits()) // MaxSendAttempts=3
	_ = mustEnqueue(t, s, KindCommand, "610", []byte(`{}`))
	requeuePending(t, s)

	calls := 0
	disp := NewDispatcher(s, map[string]SenderFunc{
		KindCommand: func(_ context.Context, _ Entry) error {
			calls++
			return errors.New("network down")
		},
	}, logx.Nop())
	for i := 0; i < 5; i++ {
		// 每轮补发前把条目拉回到期状态，模拟退避窗口已过。
		due, _ := s.DuePending(time.Now().Unix()+24*3600, 10)
		if len(due) == 0 {
			break
		}
		requeuePending(t, s)
		if _, failed := disp.ReplayOnce(context.Background()); failed == 0 {
			t.Fatalf("round %d should fail", i)
		}
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3 (then exhausted)", calls)
	}
	st, _ := s.Stats()
	if st.Exhausted != 1 || st.Pending != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

// TestSendWithOutboxDuplicateSkipsDeliver 验证 SendWithOutbox 的
// 「已有未投递结果 → 跳过本次投递」（防重复执行）。
func TestSendWithOutboxDuplicateSkipsDeliver(t *testing.T) {
	s := openTestStore(t, testLimits())
	first := mustEnqueue(t, s, KindOps, "620", []byte(`{"status":"success"}`))

	deliverCalls := 0
	err := SendWithOutbox(context.Background(), s, KindOps, "620", 620, 7, "",
		[]byte(`{"status":"success"}`),
		func(_ context.Context, _ Entry) error {
			deliverCalls++
			return nil
		}, logx.Nop())
	if !errors.Is(err, ErrDuplicate) {
		t.Fatalf("err = %v, want ErrDuplicate", err)
	}
	if deliverCalls != 0 {
		t.Fatalf("deliver called %d times, want 0", deliverCalls)
	}
	// 存量结果被提前到本轮补发。
	due, _ := s.DuePending(time.Now().Unix(), 10)
	if len(due) != 1 || due[0].ID != first.ID {
		t.Fatalf("due = %+v", due)
	}
}

// TestSendWithOutboxPersistsBeforeDeliver 验证「先落盘再投递」：
// deliver 抛错时结果已经在库里，等补发；成功则 acked。
func TestSendWithOutboxPersistsBeforeDeliver(t *testing.T) {
	s := openTestStore(t, testLimits())

	failDeliver := func(_ context.Context, _ Entry) error { return errors.New("control plane down") }
	if err := SendWithOutbox(context.Background(), s, KindCommand, "630", 630, 7, "",
		[]byte(`{"status":"success"}`), failDeliver, logx.Nop()); err == nil {
		t.Fatal("deliver failure must surface")
	}
	// 结果已在库中等待补发。
	e, found, err := s.FindPending(KindCommand, "630")
	if err != nil || !found {
		t.Fatalf("result not persisted: found=%v err=%v", found, err)
	}
	if e.Attempts != 1 || e.Status != StatusPending {
		t.Fatalf("entry = %+v", e)
	}

	// 恢复后补发成功 → acked。
	requeuePending(t, s)
	disp := NewDispatcher(s, map[string]SenderFunc{
		KindCommand: func(_ context.Context, _ Entry) error { return nil },
	}, logx.Nop())
	if sent, _ := disp.ReplayOnce(context.Background()); sent != 1 {
		t.Fatal("replay must deliver the persisted result")
	}
	st, _ := s.Stats()
	if st.Acked != 1 || st.Pending != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

// TestSendWithOutboxPersistFailureFallsBack 验证落盘失败（ErrFull 除外）
// 时退化为直传，不阻塞结果回传。
func TestSendWithOutboxPersistFailureFallsBack(t *testing.T) {
	s := openTestStore(t, testLimits())
	_ = s.Close() // 关库模拟磁盘/DB 故障

	delivered := false
	err := SendWithOutbox(context.Background(), s, KindCommand, "640", 640, 7, "",
		[]byte(`{}`),
		func(_ context.Context, _ Entry) error {
			delivered = true
			return nil
		}, logx.Nop())
	if err != nil {
		t.Fatalf("fallback deliver must not error: %v", err)
	}
	if !delivered {
		t.Fatal("fallback deliver must be attempted")
	}
}

// TestSendWithOutboxErrFullPropagates 验证 Outbox 满时错误向上传播
// （调用方决定降级），而不是假装成功。
func TestSendWithOutboxErrFullPropagates(t *testing.T) {
	s := openTestStore(t, Limits{MaxEntries: 1, PendingCap: 1, RetainAckedSec: 3600,
		DirectSendSec: 90, MaxSendAttempts: 5})
	mustEnqueue(t, s, KindCommand, "1", []byte(`{}`))

	err := SendWithOutbox(context.Background(), s, KindCommand, "2", 2, 7, "",
		[]byte(`{}`),
		func(_ context.Context, _ Entry) error {
			t.Fatal("deliver must not be called when outbox is full")
			return nil
		}, logx.Nop())
	if !errors.Is(err, ErrFull) {
		t.Fatalf("err = %v, want ErrFull", err)
	}
}

// TestDispatcherRunStopsOnCtxCancel 验证 Run 循环可被 ctx 停止。
func TestDispatcherRunStopsOnCtxCancel(t *testing.T) {
	s := openTestStore(t, testLimits())
	disp := NewDispatcher(s, map[string]SenderFunc{
		KindCommand: func(_ context.Context, _ Entry) error { return nil },
	}, logx.Nop())
	disp.SetInterval(50 * time.Millisecond) // SetInterval 最小值 2s 兜底，只验证不 panic
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		disp.Run(ctx)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("dispatcher did not stop on ctx cancel")
	}
}

// TestEntryAttemptCarriedToPayloadCaller 验证 attempt 编号随 Entry 暴露
// 给投递方（载荷由 httpreport 层填充 attempt/fencing 字段）。
func TestEntryAttemptCarriedToPayloadCaller(t *testing.T) {
	s := openTestStore(t, testLimits())
	var seen []int64
	// 同一 task 被控制面重派、节点再次执行两次（首次结果已成功投递并被
	// acked，去重护栏不会拦截第二次执行结果）。
	for i := 0; i < 2; i++ {
		if err := SendWithOutbox(context.Background(), s, KindCommand, "650", 650, 7, "",
			[]byte(`{}`),
			func(_ context.Context, e Entry) error {
				seen = append(seen, e.Attempt)
				return nil
			}, logx.Nop()); err != nil {
			t.Fatalf("send #%d: %v", i, err)
		}
	}
	// 同一 task 的两次独立执行（重派场景）→ attempt 1、2。
	if len(seen) != 2 || seen[0] != 1 || seen[1] != 2 {
		t.Fatalf("attempts = %v, want [1 2]", seen)
	}
}
