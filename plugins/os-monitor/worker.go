package main

import (
	"sync"
	"time"

	"github.com/robfig/cron/v3"

	"gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/collector"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/config"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/logger"
	"github.com/yi-nology/manage-agent/plugins/sdk"
)

const (
	PluginName    = "os_monitor"
	PluginVersion = "v1.0.0"
)

// Worker 主工作器
type Worker struct {
	cfg     *config.AppConfig
	cron    *cron.Cron
	manager *collector.Manager
	running bool
	stopCh  chan struct{}

	// mu 保护 metrics 切片：collectData 在定时器 goroutine 中 append，
	// 主循环在 pushTicker 触发时读取并重置。无锁并发访问会触发数据竞争
	// （go test -race 可检出），高频采集下可能导致 panic 或数据丢失。
	mu      sync.Mutex
	metrics []*agent.Metric
}

// NewWorker 创建工作器实例
func NewWorker(cfg *config.AppConfig) *Worker {
	return &Worker{
		cfg:     cfg,
		cron:    cron.New(cron.WithSeconds()),
		manager: collector.NewManager(cfg),
		running: false,
		stopCh:  make(chan struct{}),
	}
}

// Start 启动工作器
func (w *Worker) Start() {
	if w.running {
		return
	}

	w.running = true

	collectTicker := time.NewTicker(time.Duration(w.cfg.App.TickInterval) * time.Second)
	pushTicker := time.NewTicker(time.Duration(w.cfg.App.PushInterval) * time.Second)

	logger.Info("Worker started successfully")
	for w.running {
		select {
		case <-collectTicker.C:
			go w.collectData()
		case <-pushTicker.C:
			// 在锁内取快照并重置，避免与 collectData 的 append 并发竞争；
			// 推送在网络 IO 期间不持锁，期间新采集的数据进入新一轮 metrics。
			w.mu.Lock()
			toPush := w.metrics
			w.metrics = nil
			w.mu.Unlock()

			err := w.pushMetrics(toPush)
			if err != nil {
				logger.Error("Failed to push metrics, metric size: %d, error: %v", len(toPush), err)
			} else {
				logger.Info("Pushed %d metrics successfully", len(toPush))
			}
		}
	}

	// 等待停止信号
	<-w.stopCh
}

// Stop 停止工作器
func (w *Worker) Stop() {
	if !w.running {
		return
	}

	w.running = false
	w.cron.Stop()
	close(w.stopCh)

	logger.Info("Worker stopped")
}

// collectData 收集数据
func (w *Worker) collectData() {
	if !w.running {
		return
	}

	timestamp := time.Now()
	metrics := w.manager.Collect()
	if len(metrics) == 0 {
		logger.Info("No metrics collected")
		return
	}

	// 添加到指标列表，等待上报（与主循环的 push 快照/重置互斥）
	w.mu.Lock()
	w.metrics = append(w.metrics, metrics...)
	w.mu.Unlock()
	logger.Info("Collected %d metrics at %s", len(metrics), timestamp.Format("2006-01-02 15:04:05"))
}

// pushMetrics 推送指标数据
func (w *Worker) pushMetrics(metrics []*agent.Metric) error {
	if len(metrics) == 0 {
		return nil
	}

	metricData := &agent.MetricsData{
		TsNs: uint64(time.Now().UnixNano()),
		Groups: []*agent.MetricGroup{
			{
				Metrics: metrics,
			},
		},
	}

	// 使用SDK推送数据
	return sdk.PushMetricsData(PluginName, PluginVersion, map[string]string{}, metricData)
}
