package taskrunner

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/oekit/logx"
)

// WorkDirCleaner 周期性扫描 tasksDir 下按 task 划分的子目录，删除 mtime
// 超过 TTL 的，保持磁盘整洁。
//
// 设计要点：
//   - 扫描单元是 tasksDir 的直接子目录（每个 task 一个）。
//   - "过期"基准用子目录本身的 mtime——runner 每次写 work/archive 都会
//     让目录 mtime 更新，所以只要 task 最近 24h 内有活动就不会被清掉。
//   - 清理采用 os.RemoveAll；失败只 warn 不崩溃，下次 tick 再试。
//   - 单元测试通过 clockFunc 注入可控时间。
//   - TTL 与扫描周期可热更新（manage-agent#27）：用原子变量持有，
//     配置下发时改值即可生效，不需要重启。
type WorkDirCleaner struct {
	tasksDir string
	ttl      atomic.Int64 // 纳秒
	interval atomic.Int64 // 纳秒
	log      logx.Logger
	now      func() time.Time
}

// NewWorkDirCleaner 构造 cleaner。interval <=0 时按 ttl/4 默认；ttl
// <=0 时按 24h 默认。tasksDir 不存在不视为错误（首次启动尚无任务）。
func NewWorkDirCleaner(tasksDir string, ttl, interval time.Duration,
	log logx.Logger) *WorkDirCleaner {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if interval <= 0 {
		interval = ttl / 4
		if interval < time.Minute {
			interval = time.Minute
		}
	}
	if log == nil {
		log = logx.Nop()
	}
	c := &WorkDirCleaner{
		tasksDir: tasksDir,
		log:      log,
		now:      time.Now,
	}
	c.ttl.Store(int64(ttl))
	c.interval.Store(int64(interval))
	return c
}

// SetTTL 热更新保留时长（manage-agent#27）。<=0 时按 24h 默认。
func (c *WorkDirCleaner) SetTTL(d time.Duration) {
	if d <= 0 {
		d = 24 * time.Hour
	}
	c.ttl.Store(int64(d))
}

// SetInterval 热更新扫描周期（manage-agent#27）。<=0 时按 TTL/4 默认，
// 且不小于 1 分钟（与构造时口径一致）。
func (c *WorkDirCleaner) SetInterval(d time.Duration) {
	if d <= 0 {
		d = time.Duration(c.ttl.Load()) / 4
		if d < time.Minute {
			d = time.Minute
		}
	}
	c.interval.Store(int64(d))
}

// TTL 返回当前生效的保留时长。
func (c *WorkDirCleaner) TTL() time.Duration {
	return time.Duration(c.ttl.Load())
}

// Interval 返回当前生效的扫描周期。
func (c *WorkDirCleaner) Interval() time.Duration {
	return time.Duration(c.interval.Load())
}

// Run 阻塞运行直到 ctx 取消；每次 tick 扫描并清理一次。Start(ctx) 用
// 于独立 goroutine 托管的场景。
func (c *WorkDirCleaner) Run(ctx context.Context) {
	// 启动立即跑一次，不等第一个 tick。
	c.SweepOnce()
	for {
		// 用 timer 而不是 ticker：扫描周期可能被热生效改掉，下一轮按新周期排期。
		timer := time.NewTimer(c.Interval())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			c.SweepOnce()
		}
	}
}

// Start 在新 goroutine 里运行 Run。
func (c *WorkDirCleaner) Start(ctx context.Context) {
	go c.Run(ctx)
}

// SweepOnce 扫描一次，返回被删除的目录数和最后一个错误（若有）。
// 暴露为 public 便于测试与运维手动触发。
func (c *WorkDirCleaner) SweepOnce() (removed int, firstErr error) {
	entries, err := os.ReadDir(c.tasksDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		c.log.Warn("workdir cleaner: ReadDir failed",
			"dir", c.tasksDir, logx.ErrKey, err)
		return 0, err
	}
	threshold := c.now().Add(-c.TTL())
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		full := filepath.Join(c.tasksDir, e.Name())
		info, err := os.Stat(full)
		if err != nil {
			c.log.Warn("workdir cleaner: stat failed",
				"path", full, logx.ErrKey, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if info.ModTime().After(threshold) {
			continue
		}
		if err := os.RemoveAll(full); err != nil {
			c.log.Warn("workdir cleaner: remove failed",
				"path", full, logx.ErrKey, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		c.log.Info("workdir cleaner: removed",
			"path", full,
			"mtime", info.ModTime())
		removed++
	}
	return removed, firstErr
}
