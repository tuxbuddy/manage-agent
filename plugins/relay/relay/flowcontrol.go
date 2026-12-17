package relay

import (
	"context"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// rateLimiter 是节点级共享令牌桶（manage-agent#105）：
//   - 带宽单位 Mbps（1 Mbps = 1e6 / 8 = 125000 bytes/s）；
//   - 允许消耗未来令牌（debt）把并发等待按互斥锁到达顺序错开，避免多流同时醒来造成突发；
//   - 单次读取块上限 maxChunk（约 10ms 配额）保证大流不会长时间独占令牌、小流可及时穿插；
//   - 默认 bandwidth_mbps=0 时节点不创建 rateLimiter，转发路径零额外开销。
type rateLimiter struct {
	rateBytesPerSec float64
	burst           float64
	maxChunk        int

	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func newRateLimiter(mbps float64) *rateLimiter {
	rate := mbps * 1e6 / 8.0
	if !(rate > 0) || math.IsInf(rate, 0) || math.IsNaN(rate) {
		return nil
	}
	burst := rate * 0.05
	if burst < 2048 {
		burst = 2048
	}
	if burst > 256*1024 {
		burst = 256 * 1024
	}
	maxChunk := int(rate / 100) // 10ms 配额
	if maxChunk < 1024 {
		maxChunk = 1024
	}
	if maxChunk > 32768 {
		maxChunk = 32768
	}
	return &rateLimiter{
		rateBytesPerSec: rate,
		burst:           burst,
		maxChunk:        maxChunk,
		tokens:          burst,
		last:            time.Now(),
	}
}

// wait 消耗 n 字节令牌并在需要时限速等待；返回是否发生等待。
func (l *rateLimiter) wait(ctx context.Context, n int) (bool, error) {
	if l == nil || n <= 0 {
		return false, nil
	}
	l.mu.Lock()
	now := time.Now()
	if elapsed := now.Sub(l.last).Seconds(); elapsed > 0 {
		l.tokens += elapsed * l.rateBytesPerSec
		l.last = now
	}
	if l.tokens > l.burst {
		l.tokens = l.burst
	}
	l.tokens -= float64(n)
	var wait time.Duration
	if l.tokens < 0 {
		secs := -l.tokens / l.rateBytesPerSec
		// 防御极端小带宽导致 Duration 溢出/退化为立即放行：单次等待上限 24h。
		if secs > 86400 {
			secs = 86400
		}
		wait = time.Duration(secs * float64(time.Second))
	}
	l.mu.Unlock()
	if wait <= 0 {
		return false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return true, ctx.Err()
	case <-timer.C:
		return true, nil
	}
}

// activityTracker 记录 pipe 双向最近一次读写活动时间（UnixNano），并通过非阻塞
// 通知通道唤醒空闲看门狗重置计时器（避免周期 ticker 常驻唤醒）。
type activityTracker struct {
	last     atomic.Int64
	activity chan struct{}
}

func newActivityTracker() *activityTracker {
	t := &activityTracker{activity: make(chan struct{}, 1)}
	// 只初始化最近活动时间，不向通道发送初始事件（看门狗初始计时已从创建时刻开始）。
	t.last.Store(time.Now().UnixNano())
	return t
}

func (t *activityTracker) touch() {
	t.last.Store(time.Now().UnixNano())
	if t.activity != nil {
		select {
		case t.activity <- struct{}{}:
		default:
		}
	}
}

// pipeConn 包装 pipe 端点的读写：节点级令牌桶只在 Read 路径扣令牌（每个转发字节一次），
// 同时刷新空闲活动时间；写路径只刷新活动时间。保留 CloseWrite 半关闭语义。
type pipeConn struct {
	rwc     io.ReadWriteCloser
	node    *Node
	limiter *rateLimiter
	tracker *activityTracker
	ctx     context.Context
}

func (c *pipeConn) Read(p []byte) (int, error) {
	if c.limiter != nil && len(p) > c.limiter.maxChunk {
		p = p[:c.limiter.maxChunk]
	}
	n, err := c.rwc.Read(p)
	if n > 0 {
		if c.tracker != nil {
			c.tracker.touch()
		}
		if c.limiter != nil {
			ctx := c.ctx
			if ctx == nil && c.node != nil {
				ctx = c.node.ctx
			}
			waited, werr := c.limiter.wait(ctx, n)
			if waited && werr == nil && c.node != nil {
				c.node.throttleEvents.Add(1)
			}
			if werr != nil {
				return 0, werr
			}
			if c.tracker != nil {
				c.tracker.touch()
			}
		}
	}
	return n, err
}

func (c *pipeConn) Write(p []byte) (int, error) {
	n, err := c.rwc.Write(p)
	if n > 0 && c.tracker != nil {
		c.tracker.touch()
	}
	return n, err
}

func (c *pipeConn) Close() error { return c.rwc.Close() }

func (c *pipeConn) CloseWrite() error {
	if cw, ok := c.rwc.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.rwc.Close()
}

// pipe 是节点内代理 stream 的统一双向 pipe 入口（ingress / relay / endpoint 共用）：
//   - bandwidth_mbps=0 且 idle_timeout_ms=0：直接走原 pipe，不创建包装/协程/计时器；
//   - bandwidth_mbps>0：两侧 Read 共享节点级令牌桶；
//   - idle_timeout_ms>0：启动单个空闲看门狗协程，空闲超时关闭两端并记日志/计数。
func (n *Node) pipe(a, b io.ReadWriteCloser) {
	if n.rateLimiter == nil && n.idleTimeout <= 0 {
		pipe(a, b)
		return
	}
	var tracker *activityTracker
	if n.idleTimeout > 0 {
		tracker = newActivityTracker()
	}
	// 流级 context：空闲看门狗关闭流时同步取消，立即唤醒阻塞在令牌桶等待中的读协程。
	parentCtx := n.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	pipeCtx, cancelPipe := context.WithCancel(parentCtx)
	defer cancelPipe()
	// 仅带宽限速时 tracker 保持 nil：不产生每块读写的原子/通道开销。
	pa := &pipeConn{rwc: a, node: n, limiter: n.rateLimiter, tracker: tracker, ctx: pipeCtx}
	pb := &pipeConn{rwc: b, node: n, limiter: n.rateLimiter, tracker: tracker, ctx: pipeCtx}
	if n.idleTimeout <= 0 {
		pipe(pa, pb)
		return
	}
	done := make(chan struct{})
	go n.watchPipeIdle(pa, pb, tracker, done, cancelPipe)
	pipe(pa, pb)
	close(done)
}

// watchPipeIdle 事件驱动监测 pipe 最近活动时间：有读写时重置计时器，超过 idleTimeout
// 后关闭两端释放 stream/本地连接；无周期 ticker，空闲期间只保留单个计时器。
func (n *Node) watchPipeIdle(a, b io.Closer, tracker *activityTracker, done <-chan struct{}, cancel context.CancelFunc) {
	timeout := n.idleTimeout
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-done:
			return
		case <-tracker.activity:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(timeout)
		case <-timer.C:
			select {
			case <-done:
				return
			default:
			}
			last := time.Unix(0, tracker.last.Load())
			age := time.Since(last)
			if age < timeout {
				timer.Reset(timeout - age)
				continue
			}
			n.idleTimeouts.Add(1)
			n.log.Warn("relay stream idle timeout",
				"idle_timeout_ms", timeout.Milliseconds(),
				"idle_age_ms", age.Milliseconds())
			if cancel != nil {
				cancel()
			}
			_ = a.Close()
			_ = b.Close()
			return
		}
	}
}
