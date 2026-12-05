// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package taskrunner

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// TestRetry_SuccessOnSecondAttempt 首次失败 + 第二次成功时应返回 nil，
// 并且 attempt 计数正确（从 1 开始）。
func TestRetry_SuccessOnSecondAttempt(t *testing.T) {
	// 关掉 sleep 加速测试。
	orig := retrySleepFunc
	retrySleepFunc = func(time.Duration) {}
	defer func() { retrySleepFunc = orig }()

	var seen []int
	err := retryWithBackoff(context.Background(),
		BackoffPolicy{MaxAttempts: 3, InitialDelay: 1, MaxDelay: 1, NoJitter: true},
		func(_ context.Context, attempt int) error {
			seen = append(seen, attempt)
			if attempt < 2 {
				return errors.New("transient")
			}
			return nil
		})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if len(seen) != 2 || seen[0] != 1 || seen[1] != 2 {
		t.Fatalf("attempts = %v, want [1 2]", seen)
	}
}

// TestRetry_AllAttemptsFail_ReturnsLastErr 所有重试耗尽应返回最后一次
// 的 error；attempt 计数=MaxAttempts。
func TestRetry_AllAttemptsFail_ReturnsLastErr(t *testing.T) {
	orig := retrySleepFunc
	retrySleepFunc = func(time.Duration) {}
	defer func() { retrySleepFunc = orig }()

	var count int
	lastErr := errors.New("boom3")
	err := retryWithBackoff(context.Background(),
		BackoffPolicy{MaxAttempts: 3, InitialDelay: 1, MaxDelay: 1, NoJitter: true},
		func(_ context.Context, attempt int) error {
			count++
			if attempt < 3 {
				return fmt.Errorf("boom%d", attempt)
			}
			return lastErr
		})
	if !errors.Is(err, lastErr) {
		t.Fatalf("expected last err, got %v", err)
	}
	if count != 3 {
		t.Fatalf("count = %d, want 3", count)
	}
}

// TestRetry_NonRetryableShortCircuits NonRetryable 错误应跳过剩余重试。
func TestRetry_NonRetryableShortCircuits(t *testing.T) {
	var count int
	baseErr := errors.New("fatal")
	err := retryWithBackoff(context.Background(),
		BackoffPolicy{MaxAttempts: 5, InitialDelay: 1, NoJitter: true},
		func(_ context.Context, attempt int) error {
			count++
			return NonRetryable(baseErr)
		})
	if !IsNonRetryable(err) {
		t.Fatalf("expected IsNonRetryable true; err=%v", err)
	}
	if !errors.Is(err, baseErr) {
		t.Fatalf("err should unwrap to base; err=%v", err)
	}
	if count != 1 {
		t.Fatalf("count = %d, want 1 (short-circuit)", count)
	}
}

// TestRetry_ContextCancelInterruptsSleep 在 sleep 阶段 cancel ctx 应立刻
// 返回 ctx.Err，且不再跑下一次 attempt。
func TestRetry_ContextCancelInterruptsSleep(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var count int
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()
	err := retryWithBackoff(ctx,
		// InitialDelay=1s，确保 cancel 在 sleep 时触发。
		BackoffPolicy{MaxAttempts: 5, InitialDelay: time.Second, NoJitter: true},
		func(_ context.Context, attempt int) error {
			count++
			return errors.New("transient")
		})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want ctx.Canceled", err)
	}
	if count > 2 {
		t.Fatalf("count = %d, want <=2 (sleep should be interrupted)", count)
	}
}

// TestBackoff_NextDelayCappedAtMax 验证 nextDelay 按 multiplier 增长并
// cap 到 MaxDelay。
func TestBackoff_NextDelayCappedAtMax(t *testing.T) {
	p := BackoffPolicy{MaxDelay: 2 * time.Second, Multiplier: 3.0}
	d := 800 * time.Millisecond
	d = nextDelay(d, p) // 2.4s → cap 到 2s
	if d != 2*time.Second {
		t.Fatalf("got %v, want 2s (cap)", d)
	}
}

// TestBackoff_JitterWithinHalfWindow jitter 结果应落在 [d/2, d] 区间内。
func TestBackoff_JitterWithinHalfWindow(t *testing.T) {
	const d = time.Second
	for i := 0; i < 128; i++ {
		j := jittered(d)
		if j < d/2 || j > d {
			t.Fatalf("jittered(%v) = %v, out of [d/2, d]", d, j)
		}
	}
}

// TestRetry_NilOpReturnsError 防护：调用方传 nil op 应立即返回 error 而
// 非 panic。
func TestRetry_NilOpReturnsError(t *testing.T) {
	err := retryWithBackoff(context.Background(), BackoffPolicy{}, nil)
	if err == nil {
		t.Fatal("expected error on nil op")
	}
}
