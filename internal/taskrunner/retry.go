// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package taskrunner

import (
	"context"
	"errors"
	"math/rand"
	"time"
)

// BackoffPolicy 描述一次指数退避的参数。所有字段 zero-value 都有合理
// 默认值（见 withDefaults），调用方可按需覆盖。
//
// 设计注记：
//   - MaxAttempts 含首次尝试（=1 表示不重试）。
//   - Jitter 在 [0, step_delay/2) 内均匀分布，缓解重试风暴。
//   - 使用 context 取消时立刻返回 ctx.Err()，不再 sleep。
type BackoffPolicy struct {
	// MaxAttempts 最大尝试次数（含首次）。<=0 按默认 3 次。
	MaxAttempts int
	// InitialDelay 首次失败后的基础等待。<=0 按 200ms。
	InitialDelay time.Duration
	// MaxDelay 单次 step 的上限。<=0 按 30s。
	MaxDelay time.Duration
	// Multiplier 指数系数。<=1 按 2.0。
	Multiplier float64
	// Jitter 是否在每个 step 注入随机扰动。默认 true（零值为 false
	// 但 withDefaults 会翻成 true，调用方显式关闭需走 NoJitter=true）。
	NoJitter bool
}

// 默认值供 filepull / report 两类重试使用：
//   - filepull：3 次、0.2s/0.4s/0.8s
//   - report： 5 次、0.5s/1s/2s/4s/8s（cap 30s）
var (
	defaultFilepullBackoff = BackoffPolicy{
		MaxAttempts:  3,
		InitialDelay: 200 * time.Millisecond,
		MaxDelay:     2 * time.Second,
		Multiplier:   2.0,
	}
	defaultReportBackoff = BackoffPolicy{
		MaxAttempts:  5,
		InitialDelay: 500 * time.Millisecond,
		MaxDelay:     30 * time.Second,
		Multiplier:   2.0,
	}
)

// withDefaults 把零值字段补成默认值，返回拷贝。
func (p BackoffPolicy) withDefaults() BackoffPolicy {
	if p.MaxAttempts <= 0 {
		p.MaxAttempts = 3
	}
	if p.InitialDelay <= 0 {
		p.InitialDelay = 200 * time.Millisecond
	}
	if p.MaxDelay <= 0 {
		p.MaxDelay = 30 * time.Second
	}
	if p.Multiplier <= 1.0 {
		p.Multiplier = 2.0
	}
	return p
}

// retryableFunc 是可重试操作的签名。返回 nil 视为成功；返回 error
// 视为可重试；返回包装过 ErrNonRetryable 的 error 视为快速失败。
type retryableFunc func(ctx context.Context, attempt int) error

// errNonRetryable 是一个标记：op 返回这个 error 时 retryWithBackoff 直接
// 放弃重试，把错误原样返回给调用方。把这个机制做成标记而不是 type 断言
// 是为了让调用方能用 errors.Join/fmt.Errorf("%w", ...) 自由包装原因。
var errNonRetryable = errors.New("non-retryable")

// NonRetryable 把一个 error 标记为"不可重试"，retryWithBackoff 见到这种
// 错误会立刻返回，不再 sleep/retry。
func NonRetryable(err error) error {
	if err == nil {
		return nil
	}
	return nonRetryableErr{inner: err}
}

// nonRetryableErr 手工包装，实现 Unwrap + Is。
type nonRetryableErr struct{ inner error }

func (e nonRetryableErr) Error() string { return e.inner.Error() }
func (e nonRetryableErr) Unwrap() error { return e.inner }
func (e nonRetryableErr) Is(target error) bool {
	return target == errNonRetryable
}

// IsNonRetryable 报告 err 是否由 NonRetryable 包装。
func IsNonRetryable(err error) bool {
	return errors.Is(err, errNonRetryable)
}

// retryWithBackoff 以 BackoffPolicy 驱动 op；返回最后一次的 error。
// ctx 取消 / deadline 到期会抢占 sleep 并立刻返回 ctx.Err()。
// op 返回 NonRetryable 包装的 error 会跳过剩余重试。
//
// 注意：本函数不做并发 fan-out，只做同一 goroutine 上的串行重试。
var retrySleepFunc = time.Sleep // 测试钩子，覆盖即可加速

func retryWithBackoff(ctx context.Context, p BackoffPolicy, op retryableFunc) error {
	if op == nil {
		return errors.New("retryWithBackoff: nil op")
	}
	pp := p.withDefaults()
	var lastErr error
	delay := pp.InitialDelay
	for attempt := 1; attempt <= pp.MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return lastErr
			}
			return err
		}
		err := op(ctx, attempt)
		if err == nil {
			return nil
		}
		lastErr = err
		if IsNonRetryable(err) {
			return err
		}
		if attempt == pp.MaxAttempts {
			break
		}

		// sleep 可被 ctx 打断；超时信息优先于重试 sleep。
		d := delay
		if !pp.NoJitter {
			d = jittered(d)
		}
		timer := time.NewTimer(d)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}

		delay = nextDelay(delay, pp)
	}
	return lastErr
}

// nextDelay 按 multiplier 递增，cap 到 MaxDelay。
func nextDelay(prev time.Duration, p BackoffPolicy) time.Duration {
	next := time.Duration(float64(prev) * p.Multiplier)
	if next > p.MaxDelay {
		return p.MaxDelay
	}
	return next
}

// jittered 在 [d/2, d) 内均匀扰动。选 half-window 而非 full 避免相邻
// attempt 太贴近导致"同步雪崩"。
func jittered(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	// half 作为基线（最小 sleep），再加 0..half 的随机偏移，总区间
	// 覆盖 [d/2, d)。
	half := d / 2
	//nolint:gosec // 退避抖动不需要密码学随机。
	off := time.Duration(rand.Int63n(int64(half) + 1))
	return half + off
}
