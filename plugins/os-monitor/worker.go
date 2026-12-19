package main

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/collector/cgroup"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/os-monitor/logger"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
)

const (
	PluginName    = "os_monitor"
	PluginVersion = "v1.0.0"

	// maxBufferedMetrics 限制待推送缓冲：agent 长时间不可达时丢最旧，
	// 防止内存无界增长。
	maxBufferedMetrics = 20000

	// maxBufferedEvidence 限制节流证据缓冲（与指标面同为丢最旧；单轮
	// 证据 ≤ TopK 条，缓冲上限远大于一轮，只在长时间断链时触发）。
	maxBufferedEvidence = 512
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
	//（go test -race 可检出），高频采集下可能导致 panic 或数据丢失。
	mu      sync.Mutex
	metrics []*agent.Metric

	// 节流证据面（manage-service#47）：cgroup cpu.stat 增量采集与缓冲。
	// throttleMu 与 mu 分开——证据与指标的产量、上限、消费节奏都不同，
	// 混在一个缓冲里会互相挤占。
	throttleMu       sync.Mutex
	throttle         *cgroup.Collector
	throttleInterval time.Duration // <= 0 表示关闭节流证据面
	throttleLastRun  time.Time
	evidence         []Evidence
}

// NewWorker 创建工作器实例
func NewWorker(cfg *config.AppConfig) *Worker {
	w := &Worker{
		cfg:     cfg,
		cron:    cron.New(cron.WithSeconds()),
		manager: collector.NewManager(cfg),
		running: false,
		stopCh:  make(chan struct{}),
	}
	// 节流证据面（manage-service#47）：interval <= 0 表示关闭
	//（配置层缺省 60s，负值为显式关闭）；上限来自配置（0 → 包内默认）。
	if cfg.Cgroup.Throttle.Interval > 0 {
		w.throttleInterval = time.Duration(cfg.Cgroup.Throttle.Interval) * time.Second
		w.throttle = cgroup.New(cgroup.Options{
			MaxGroups: cfg.Cgroup.Throttle.MaxGroups,
			TopK:      cfg.Cgroup.Throttle.TopK,
		})
	}
	return w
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
						// 逐 push 日志降到 Debug（#122）：缺省 info 级别下每 10s 一条约 1 万行/天。
						logger.Debug("Pushed %d metrics successfully", len(toPush))
					}

					// 节流证据与指标分通道推送（data_type=42）：指标失败
					// 不拖累证据，反之亦然；证据同样在锁内取快照后网络 IO。
					w.throttleMu.Lock()
					toPushEv := w.evidence
					w.evidence = nil
					w.throttleMu.Unlock()
					if len(toPushEv) > 0 {
						if evErr := pushEvidence(PluginName, PluginVersion, toPushEv); evErr != nil {
							logger.Error("Failed to push evidence, evidence size: %d, error: %v", len(toPushEv), evErr)
						} else {
							logger.Info("Pushed %d evidence records successfully", len(toPushEv))
						}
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
		// 逐 tick 日志降到 Debug（#122）：空 tick 在非容器节点是常态，info 级别刷屏。
		logger.Debug("No metrics collected")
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
	// 逐 tick 日志降到 Debug（#122）：每 10s 一条在缺省 info 级别下约 1 万行/天。
	logger.Debug("Collected %d metrics at %s", len(metrics), timestamp.Format("2006-01-02 15:04:05"))

	// 节流证据面独立节流（throttleInterval），与指标 tick 解耦。
	w.collectThrottle()
}

// collectThrottle 采集一轮 cgroup 节流证据（按 throttleInterval 节流），
// 构建 Evidence Contract 记录进缓冲（超上限丢最旧）。首跑只建基线、
// 窗口内无节流、源不可用的 unsupported 记录均在 buildThrottleEvidence
// 内按契约口径处置。
func (w *Worker) collectThrottle() {
	if w.throttle == nil || w.throttleInterval <= 0 {
		return
	}
	now := time.Now()
	if !w.throttleLastRun.IsZero() && now.Sub(w.throttleLastRun) < w.throttleInterval {
		return
	}
	w.throttleLastRun = now
	res := w.throttle.Collect()
	recs := buildThrottleEvidence(res, nodeResourceID(), w.throttleInterval, now)
	if len(recs) == 0 {
		return
	}
	w.throttleMu.Lock()
	w.evidence = append(w.evidence, recs...)
	if len(w.evidence) > maxBufferedEvidence {
		dropped := len(w.evidence) - maxBufferedEvidence
		w.evidence = w.evidence[dropped:]
		logger.Warn("Evidence buffer overflow, dropped %d oldest evidence records", dropped)
	}
	w.throttleMu.Unlock()
	logger.Info("Collected %d cpu.throttling evidence records", len(recs))
}

// pushMetrics 推送指标数据
func (w *Worker) pushMetrics(metrics []*agent.Metric) error {
	metrics = latestMetricsBySeries(metrics)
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
