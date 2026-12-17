package main

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/collector"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/logger"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
)

const (
	PluginName    = "kernel_monitor"
	PluginVersion = "v1.0.0"

	// maxBufferedMetrics 限制待推送缓冲：agent 长时间不可达时丢最旧，
	// 防止内存无界增长（与 os-monitor 同纪律）。
	maxBufferedMetrics = 20000
)

// Worker 主工作器：按 tick 采集、按 push 间隔推送（os-monitor 同构，
// 去掉 cron/evidence——本插件只有指标面）。
type Worker struct {
	cfg     *config.AppConfig
	manager *collector.Manager
	running bool
	stopCh  chan struct{}

	// collecting/pushing 防止上一轮采集/推送未完成时重复起 goroutine 堆积。
	collecting atomic.Bool
	pushing    atomic.Bool

	// mu 保护 metrics 切片：collectData 在定时器 goroutine 中 append，
	// 推送时读取并重置（数据竞争由 -race 测试护栏）。
	mu      sync.Mutex
	metrics []*agent.Metric
}

// NewWorker 创建工作器实例。
func NewWorker(cfg *config.AppConfig) *Worker {
	return &Worker{
		cfg:     cfg,
		manager: collector.NewManager(cfg),
		running: false,
		stopCh:  make(chan struct{}),
	}
}

// Start 启动工作器（阻塞至 Stop）。
func (w *Worker) Start() {
	if w.running {
		return
	}
	w.running = true

	collectTicker := time.NewTicker(time.Duration(w.cfg.App.TickInterval) * time.Second)
	pushTicker := time.NewTicker(time.Duration(w.cfg.App.PushInterval) * time.Second)
	defer collectTicker.Stop()
	defer pushTicker.Stop()

	logger.Info("Worker started successfully")
	for w.running {
		select {
		case <-collectTicker.C:
			// 上一轮采集未结束时跳过本轮，避免慢采集时 goroutine 堆积。
			if w.collecting.CompareAndSwap(false, true) {
				go func() {
					defer w.collecting.Store(false)
					w.collectData()
				}()
			}
		case <-pushTicker.C:
			// 推送移出主循环：SDK 写超时兜底后单次推送最多阻塞 10s，
			// 但仍不应挡住采集 tick。
			if w.pushing.CompareAndSwap(false, true) {
				go func() {
					defer w.pushing.Store(false)
					// 锁内取快照并重置，网络 IO 期间不持锁。
					w.mu.Lock()
					toPush := w.metrics
					w.metrics = nil
					w.mu.Unlock()

					if err := w.pushMetrics(toPush); err != nil {
						logger.Error("Failed to push metrics, metric size: %d, error: %v", len(toPush), err)
					} else if len(toPush) > 0 {
						logger.Info("Pushed %d metrics successfully", len(toPush))
					}
				}()
			}
		}
	}

	<-w.stopCh
}

// Stop 停止工作器。
func (w *Worker) Stop() {
	if !w.running {
		return
	}
	w.running = false
	close(w.stopCh)
	logger.Info("Worker stopped")
}

// collectData 收集一轮数据进缓冲（超上限丢最旧）。
func (w *Worker) collectData() {
	if !w.running {
		return
	}
	timestamp := time.Now()
	metrics := w.manager.Collect()

	w.mu.Lock()
	w.metrics = append(w.metrics, metrics...)
	if len(w.metrics) > maxBufferedMetrics {
		dropped := len(w.metrics) - maxBufferedMetrics
		w.metrics = w.metrics[dropped:]
		logger.Warn("Metric buffer overflow, dropped %d oldest metrics", dropped)
	}
	w.mu.Unlock()
	logger.Debug("Collected %d metrics at %s", len(metrics), timestamp.Format("2006-01-02 15:04:05"))
}

// pushMetrics 推送指标数据（MetricGroup 带插件名，与 disk-health 同口径）。
func (w *Worker) pushMetrics(metrics []*agent.Metric) error {
	metrics = latestMetricsBySeries(metrics)
	if len(metrics) == 0 {
		return nil
	}
	metricData := &agent.MetricsData{
		TsNs: uint64(time.Now().UnixNano()),
		Groups: []*agent.MetricGroup{
			{
				Name:    PluginName,
				Metrics: metrics,
			},
		},
	}
	return sdk.PushMetricsData(PluginName, PluginVersion, map[string]string{}, metricData)
}
