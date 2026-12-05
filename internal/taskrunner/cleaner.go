// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package taskrunner

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"go.uber.org/zap"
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
type WorkDirCleaner struct {
	tasksDir string
	ttl      time.Duration
	interval time.Duration
	log      *zap.Logger
	now      func() time.Time
}

// NewWorkDirCleaner 构造 cleaner。interval <=0 时按 ttl/4 默认；ttl
// <=0 时按 24h 默认。tasksDir 不存在不视为错误（首次启动尚无任务）。
func NewWorkDirCleaner(tasksDir string, ttl, interval time.Duration,
	log *zap.Logger) *WorkDirCleaner {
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
		log = zap.NewNop()
	}
	return &WorkDirCleaner{
		tasksDir: tasksDir,
		ttl:      ttl,
		interval: interval,
		log:      log,
		now:      time.Now,
	}
}

// Run 阻塞运行直到 ctx 取消；每次 tick 扫描并清理一次。Start(ctx) 用
// 于独立 goroutine 托管的场景。
func (c *WorkDirCleaner) Run(ctx context.Context) {
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	// 启动立即跑一次，不等第一个 tick。
	c.SweepOnce()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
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
			zap.String("dir", c.tasksDir), zap.Error(err))
		return 0, err
	}
	threshold := c.now().Add(-c.ttl)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		full := filepath.Join(c.tasksDir, e.Name())
		info, err := os.Stat(full)
		if err != nil {
			c.log.Warn("workdir cleaner: stat failed",
				zap.String("path", full), zap.Error(err))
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
				zap.String("path", full), zap.Error(err))
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		c.log.Info("workdir cleaner: removed",
			zap.String("path", full),
			zap.Time("mtime", info.ModTime()))
		removed++
	}
	return removed, firstErr
}
