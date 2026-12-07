// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package data

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
)

// CollectorConfig 控制可选的内置数据采集器。
//
// 内置采集器作为"最小可用"采集入口，按固定周期把占位载荷交给
// Reporter.Report，替换旧的"构造帧直发"写法，让数据上报链路的
// 最后一公里（采集器 → Reporter → Gateway → DataProxy → Kafka）
// 真正闭合。
//
// 真实业务数据采集应在此之上按领域拆分独立模块（例如 /proc 解析、
// 容器运行时指标、审计日志摘要），它们都应当通过调用 Reporter.Report
// 把 payload 交给上报器，而不是直接构造帧发送。
type CollectorConfig struct {
	// Enabled 为 true 时才启动内置采集器；生产默认保持关闭，
	// 仅在 E2E 联调或演示时打开。
	Enabled bool
	// Interval 控制采集周期；为 0 时退化为 30s。
	Interval time.Duration
	// PayloadSize 为 0 时采集器会构造一个 ~128B 的占位 JSON；
	// >0 则填充到指定字节数（用于压测场景）。
	PayloadSize int
}

// DefaultCollectorConfig 返回关闭态的默认配置，避免误触发占位流量。
func DefaultCollectorConfig() CollectorConfig {
	return CollectorConfig{
		Enabled:     false,
		Interval:    30 * time.Second,
		PayloadSize: 0,
	}
}

// Collector 是内置的占位数据采集器，演示如何把采集结果交给 Reporter。
type Collector struct {
	cfg       CollectorConfig
	reporter  *Reporter
	agentID   uint64
	log       *zap.Logger
	stopCh    chan struct{}
	doneCh    chan struct{}
	stopOnce  sync.Once
	sentCount uint64
}

// NewCollector 构造一个采集器实例，但不会自动启动；调用 Start 激活后
// 台协程，Stop 用于优雅关停。
func NewCollector(cfg CollectorConfig, reporter *Reporter, agentID uint64, log *zap.Logger) *Collector {
	if cfg.Interval <= 0 {
		cfg.Interval = 30 * time.Second
	}
	return &Collector{
		cfg:      cfg,
		reporter: reporter,
		agentID:  agentID,
		log:      log,
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
}

// Start 启动采集循环；若 Enabled=false 则直接返回，保持零开销。
func (c *Collector) Start() {
	if !c.cfg.Enabled {
		close(c.doneCh)
		c.log.Info("builtin collector disabled, skipping start")
		return
	}
	c.log.Info("builtin collector starting",
		zap.Duration("interval", c.cfg.Interval),
		zap.Int("payload_size", c.cfg.PayloadSize))
	go c.loop()
}

// Stop 通知采集循环退出并等待其完成。重复调用安全。
func (c *Collector) Stop() {
	c.stopOnce.Do(func() {
		close(c.stopCh)
	})
	<-c.doneCh
}

// SentCount 返回已成功提交给 Reporter 的采样次数（原子读），便于测试
// 或观测断言。
func (c *Collector) SentCount() uint64 {
	return atomic.LoadUint64(&c.sentCount)
}

// loop 周期性构造占位 payload 并交给 Reporter。
//
// 关键点：
//  1. 使用 Reporter.Report，而不是直接构造 DATA_SMALL 帧——这让小包
//     ACK + 重传 + 幂等去重这条可靠链路天然生效。
//  2. 大载荷会被 Report 自动路由到 LargeReporter（若已配置），统一
//     入口避免两条路径割裂。
func (c *Collector) loop() {
	defer close(c.doneCh)
	ticker := time.NewTicker(c.cfg.Interval)
	defer ticker.Stop()
	// 启动后先立即发一次，方便联调时快速观察。
	c.sample()
	for {
		select {
		case <-c.stopCh:
			c.log.Info("builtin collector stopped",
				zap.Uint64("sent_count", c.SentCount()))
			return
		case <-ticker.C:
			c.sample()
		}
	}
}

func (c *Collector) sample() {
	payload, err := c.buildPayload()
	if err != nil {
		c.log.Warn("collector build payload failed", zap.Error(err))
		return
	}
	// taskID=0 表示"非任务触发的主动采样"；Reporter 当前仅在大包路径
	// 需要 taskID，小包路径会忽略。
	if err := c.reporter.Report(payload, 0); err != nil {
		c.log.Warn("collector report failed",
			zap.Int("payload_size", len(payload)), zap.Error(err))
		return
	}
	atomic.AddUint64(&c.sentCount, 1)
}

// buildPayload 生成占位 JSON；有 PayloadSize 配置时补齐到目标大小。
func (c *Collector) buildPayload() ([]byte, error) {
	sample := map[string]any{
		"agent_id":    c.agentID,
		"sampled_at":  time.Now().UnixMilli(),
		"schema":      "ocm.builtin.placeholder.v1",
		"description": "builtin collector placeholder sample",
	}
	body, err := json.Marshal(sample)
	if err != nil {
		return nil, err
	}
	target := c.cfg.PayloadSize
	if target <= 0 || target <= len(body) {
		return body, nil
	}
	// 按需填充到目标字节数（压测/阈值验证场景），填充在结尾保持 JSON
	// 头部仍可被肉眼检查。
	padded := make([]byte, target)
	copy(padded, body)
	// 剩余位置填充 0x20（空格），避免引入不可打印字节。
	for i := len(body); i < target; i++ {
		padded[i] = 0x20
	}
	return padded, nil
}

// RunWithContext 使用 context 托管采集器生命周期，等价于调用 Start 并
// 在 ctx.Done 时调用 Stop；用于希望与主循环共享 context 的调用方。
func (c *Collector) RunWithContext(ctx context.Context) {
	c.Start()
	go func() {
		<-ctx.Done()
		c.Stop()
	}()
}
