package main

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/robfig/cron/v3"

	"gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/logger"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
)

const (
	PluginName    = "os_monitor"
	PluginVersion = "v1.0.0"

	// maxBufferedMetrics 限制待推送缓冲：agent 长时间不可达时丢最旧，
	// 防止内存无界增长。
	maxBufferedMetrics = 20000
)

// Worker 主工作器
type Worker struct {
	cfg     *config.AppConfig
	cron    *cron.Cron
	manager *collector.Manager
	running bool
	stopCh  chan struct{}

	// collecting/pushing 防止上一轮采集/推送未完成时重复起 goroutine 堆积。
	collecting atomic.Bool
	pushing    atomic.Bool

	// mu 保护 metrics 切片：collectData 在定时器 goroutine 中 append，
	// 推送时读取并重置。无锁并发访问会触发数据竞争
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
			// 上一轮采集未结束时跳过本轮，避免慢采集时 goroutine 堆积。
			if w.collecting.CompareAndSwap(false, true) {
				go func() {
					defer w.collecting.Store(false)
					w.collectData()
				}()
			}
		case <-pushTicker.C:
			// 推送移出主循环：SDK 写超时兜底后单次推送最多阻塞 10s，
			// 但仍不应挡住采集 tick；进行中的推送期间新数据留在缓冲区。
			if w.pushing.CompareAndSwap(false, true) {
				go func() {
					defer w.pushing.Store(false)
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
				}()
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

	// 添加到指标列表，等待上报（与推送的快照/重置互斥）；超上限丢最旧。
	w.mu.Lock()
	w.metrics = append(w.metrics, metrics...)
	if len(w.metrics) > maxBufferedMetrics {
		dropped := len(w.metrics) - maxBufferedMetrics
		w.metrics = w.metrics[dropped:]
		logger.Warn("Metric buffer overflow, dropped %d oldest metrics", dropped)
	}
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
