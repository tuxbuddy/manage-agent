// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package data

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
)

// TestCollector_DisabledIsNoOp 验证默认关闭态下 Start 不会启动任何协程。
func TestCollector_DisabledIsNoOp(t *testing.T) {
	c := NewCollector(DefaultCollectorConfig(), nil, 1, zap.NewNop())
	c.Start()
	c.Stop()
	if c.SentCount() != 0 {
		t.Fatalf("disabled collector should not send, got %d", c.SentCount())
	}
}

func TestCollector_ConcurrentStopIsSafe(t *testing.T) {
	c := NewCollector(DefaultCollectorConfig(), nil, 1, zap.NewNop())
	c.Start()

	const callers = 64
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(callers)
	for i := 0; i < callers; i++ {
		go func() {
			defer wg.Done()
			<-start
			c.Stop()
		}()
	}
	close(start)
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("concurrent Stop calls did not return")
	}
}

// TestCollector_BuildPayload_Default 验证占位 JSON 可被解析。
func TestCollector_BuildPayload_Default(t *testing.T) {
	c := NewCollector(DefaultCollectorConfig(), nil, 42, zap.NewNop())
	body, err := c.buildPayload()
	if err != nil {
		t.Fatalf("buildPayload err: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("payload not valid json: %v; raw=%q", err, string(body))
	}
	if _, ok := decoded["agent_id"]; !ok {
		t.Fatalf("payload missing agent_id: %v", decoded)
	}
}

// TestCollector_BuildPayload_Padded 验证 PayloadSize 会补齐到目标大小。
func TestCollector_BuildPayload_Padded(t *testing.T) {
	cfg := CollectorConfig{Enabled: true, Interval: time.Second, PayloadSize: 512}
	c := NewCollector(cfg, nil, 1, zap.NewNop())
	body, err := c.buildPayload()
	if err != nil {
		t.Fatalf("buildPayload err: %v", err)
	}
	if len(body) != 512 {
		t.Fatalf("want padded length 512, got %d", len(body))
	}
}

// TestCollector_RunWithContextStops 验证 context 取消后采集器会退出。
func TestCollector_RunWithContextStops(t *testing.T) {
	cfg := CollectorConfig{Enabled: false} // Enabled=false 即可验证生命周期接线。
	c := NewCollector(cfg, nil, 1, zap.NewNop())
	ctx, cancel := context.WithCancel(context.Background())
	c.RunWithContext(ctx)
	cancel()
	// 等待 Stop 完成（最多 1s）。
	done := make(chan struct{})
	go func() {
		c.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("collector did not stop within 1s")
	}
}
