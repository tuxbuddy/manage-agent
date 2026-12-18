package taskrunner

import (
	"context"
	"errors"
	"time"

	"github.com/oekit/concurrency/retry"
)

// BackoffPolicy 描述一次指数退避的参数。所有字段 zero-value 都有合理
// 默认值（见 withDefaults），调用方可按需覆盖。
//
// 设计注记：
//   - MaxAttempts 含首次尝试（=1 表示不重试）。
//   - 退避序列/封顶/ctx 取消/抖动由 oekit/concurrency/retry 单点实现。
//   - Jitter 在 [0, step_delay/2) 内均匀扰动（半窗），缓解重试风暴。
type BackoffPolicy struct {
	// MaxAttempts 最大尝试次数（含首次）。<=0 按默认 3 次。
	MaxAttempts int
	// InitialDelay 首次失败后的基础等待。<=0 按 200ms。
	InitialDelay time.Duration
	// MaxDelay 单次 step 的上限。<=0 按 30s。
	MaxDelay time.Duration
	// NoJitter 关闭随机抖动（零值 = 开启抖动）。
	NoJitter bool
}

// 默认值供 filepull / report 两类重试使用：
//   - filepoll：3 次、0.2s/0.4s/0.8s
//   - report： 5 次、0.5s/1s/2s/4s/8s（cap 30s）
var (
	defaultFilepullBackoff = BackoffPolicy{
		MaxAttempts:  3,
		InitialDelay: 200 * time.Millisecond,
		MaxDelay:     2 * time.Second,
	}
	defaultReportBackoff = BackoffPolicy{
		MaxAttempts:  5,
		InitialDelay: 500 * time.Millisecond,
		MaxDelay:     30 * time.Second,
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
	return p
}

// retryConfig 把 BackoffPolicy 映射为 oekit/concurrency/retry 的配置。
//
// 半窗抖动 [d/2, d) 的等价映射：retry 的 JitterRatio 是单边向上
// [d, d*(1+ratio))，故把基数与上限都折半并取 ratio=1：
// 实际等待 = [d/2, d) 且封顶仍为 MaxDelay。
func (p BackoffPolicy) retryConfig() retry.Config {
	cfg := retry.Config{
		Attempts:    p.MaxAttempts,
		Delay:       p.InitialDelay,
		MaxDelay:    p.MaxDelay,
		Exponential: true,
		Retryable:   func(err error) bool { return !IsNonRetryable(err) },
	}
	if !p.NoJitter {
		cfg.Delay = p.InitialDelay / 2
		cfg.MaxDelay = p.MaxDelay / 2
		cfg.JitterRatio = 1.0
	}
	return cfg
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
// 重试循环/退避/抖动统一委托 oekit/concurrency/retry.Do，仅保留
// BackoffPolicy 的字段形状以兼容既有调用点。
func retryWithBackoff(ctx context.Context, p BackoffPolicy, op retryableFunc) error {
	if op == nil {
		return errors.New("retryWithBackoff: nil op")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return retry.Do(ctx, p.withDefaults().retryConfig(), func(attempt int) error {
		return op(ctx, attempt)
	})
}
