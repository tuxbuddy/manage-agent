package main

import (
	"sync"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/exporter-bridge/bridge"
	"github.com/tuxbuddy/manage-agent/plugins/exporter-bridge/logger"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
)

const (
	// PluginName 是插件名（协议头 / MetricGroup 归组 / 控制面清单）。
	PluginName = "exporter_bridge"
	// PluginVersion 是插件版本。
	PluginVersion = "v1.0.0"
)

// Worker 主工作器：Runtime 各实例按各自 interval 抓取/拨测写 Buffer，
// worker 按 push_interval 汇总批量推送（sdk.PushMetricsDataBatch，
// 每条 MetricsData 的 TsNs = 抓取时刻；与 kernel-monitor 的 tick/push
// 双周期同构）。
type Worker struct {
	cfg       *bridge.AppConfig
	buf       *bridge.ItemBuffer
	rt        *bridge.Runtime
	pushEvery time.Duration
	stopCh    chan struct{}
	stopOnce  sync.Once
	done      chan struct{}
}

// NewWorker 构造 worker（缓冲 + Runtime 均已就绪；测试可直接取 Runtime）。
func NewWorker(cfg *bridge.AppConfig) *Worker {
	buf := bridge.NewItemBuffer(cfg.Bridge.MaxBufferedItems)
	rt := bridge.NewRuntime(cfg, buf)
	return &Worker{
		cfg:       cfg,
		buf:       buf,
		rt:        rt,
		pushEvery: time.Duration(cfg.App.PushIntervalSec * float64(time.Second)),
		stopCh:    make(chan struct{}),
		done:      make(chan struct{}),
	}
}

// Runtime 暴露运行时（单测断言状态/子进程计数用）。
func (w *Worker) Runtime() *bridge.Runtime { return w.rt }

// Start 启动 Runtime 与推送循环（阻塞至 Stop）。
func (w *Worker) Start() {
	defer close(w.done)
	// Start 只做启动期校验抓取与循环拉起（有界超时）；冲突等启动期错误
	// 记日志：被拒实例进 unsupported/conflict 态，健康实例照常运行。
	if err := w.rt.Start(); err != nil {
		logger.Error("Runtime start rejected: %v", err)
	}

	ticker := time.NewTicker(w.pushEvery)
	defer ticker.Stop()
	for {
		select {
		case <-w.stopCh:
			return
		case <-ticker.C:
			w.flush()
		}
	}
}

// flush 取走缓冲并批量推送（单条 MetricsData ≤ ChunkMetrics 条指标，
// PushMetricsDataBatch 按帧打包，控制面零改动走既有 metrics 通道）。
func (w *Worker) flush() {
	items := w.buf.TakeAll()
	if len(items) == 0 {
		return
	}
	if err := sdk.PushMetricsDataBatch(PluginName, PluginVersion, map[string]string{}, items); err != nil {
		logger.Error("Failed to push metrics, item size: %d, error: %v", len(items), err)
		return
	}
	logger.Info("Pushed %d metric items successfully", len(items))
}

// Stop 停止推送循环、回收全部子进程，并尽力推送残留缓冲。
func (w *Worker) Stop() {
	w.stopOnce.Do(func() { close(w.stopCh) })
	w.rt.Stop()
	w.flush() // 停机前尽力而为的最后一次推送
	<-w.done
	logger.Info("Worker stopped")
}
