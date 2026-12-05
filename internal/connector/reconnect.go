// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package connector

import (
	"math/rand"
	"time"

	"go.uber.org/zap"
)

// Reconnector 处理指数退避的重连。
type Reconnector struct {
	connector *Connector
	maxDelay  time.Duration
	jitter    float64
	log       *zap.Logger
}

// NewReconnector 创建一个使用指数退避的重连器。
func NewReconnector(c *Connector, log *zap.Logger) *Reconnector {
	return &Reconnector{
		connector: c,
		maxDelay:  30 * time.Second,
		jitter:    0.2, // ±20%
		log:       log,
	}
}

// ReconnectLoop 以指数退避的方式尝试重连。
// 在连接建立或 quit 通道关闭时返回。
func (r *Reconnector) ReconnectLoop(quit <-chan struct{}) bool {
	delays := []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		30 * time.Second,
	}

	attempt := 0
	for {
		select {
		case <-quit:
			return false
		default:
		}

		err := r.connector.Connect()
		if err == nil {
			return true
		}

		delay := delays[attempt]
		if attempt < len(delays)-1 {
			attempt++
		}

		// 应用抖动：±20%
		jittered := applyJitter(delay, r.jitter)
		r.log.Warn("reconnect failed, retrying",
			zap.Int("attempt", attempt),
			zap.Duration("delay", jittered),
			zap.Error(err))

		select {
		case <-time.After(jittered):
		case <-quit:
			return false
		}
	}
}

func applyJitter(d time.Duration, jitter float64) time.Duration {
	delta := float64(d) * jitter
	min := float64(d) - delta
	max := float64(d) + delta
	return time.Duration(min + rand.Float64()*(max-min))
}
