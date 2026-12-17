// 中继插件运行态自观测（manage-agent#102）。
//
// 默认关：relay.telemetry.enabled=false 时不建 reporter/goroutine/ticker，
// 不触发 SDK 握手、不推任何指标序列（与现状逐字节一致）。
// 开启后按 relay.telemetry.push_interval（默认 60s）经插件 SDK 指标通道
// （sdk.PushMetricsData，data_type=1 既有路径）周期上报有界指标集：
//   - 会话/路由：relay.parent_connected / relay.children
//   - 流：relay.streams_active / relay.streams_total
//   - OPEN 结果：relay.open_total{result}（标签只允许 9 个固定错误码/ok）
//   - 链路：relay.dial_failures_total / relay.reconnects_total / relay.failovers_total
//   - 主备：relay.active_uplink_priority（当前 active 父链路 priority，无则 -1）
//   - 流控：relay.throttle_events_total / relay.idle_timeouts_total（manage-agent#105）
//   - 流量：relay.bytes_rx_total / relay.bytes_tx_total
//
// 标签严格有界：除 open_total 的 result 外不带任何标签，禁止 peer_id/target/service 等高基数维度。
package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
	"github.com/tuxbuddy/manage-agent/plugins/relay/relay"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
)

const (
	// PluginName 是插件名（SDK 帧名 / MetricGroup 名，与插件清单 name 一致）。
	PluginName = "relay"
	// PluginVersion 是插件版本。
	PluginVersion = "v1.0.0"

	MetricParentConnected      = "relay.parent_connected"
	MetricChildren             = "relay.children"
	MetricStreamsActive        = "relay.streams_active"
	MetricStreamsTotal         = "relay.streams_total"
	MetricOpenTotal            = "relay.open_total"
	MetricDialFailures         = "relay.dial_failures_total"
	MetricReconnects           = "relay.reconnects_total"
	MetricFailovers            = "relay.failovers_total"
	MetricActiveUplinkPriority = "relay.active_uplink_priority"
	MetricThrottleEvents       = "relay.throttle_events_total"
	MetricIdleTimeouts         = "relay.idle_timeouts_total"
	MetricBytesRxTotal         = "relay.bytes_rx_total"
	MetricBytesTxTotal         = "relay.bytes_tx_total"
	tagOpenResult              = "result"
)

// buildRelayMetrics 把节点运行态快照转成指标列表（纯函数，便于单测与字典对账）。
func buildRelayMetrics(stats relay.Stats, tsNs uint64) []*agent.Metric {
	metrics := make([]*agent.Metric, 0, 8+len(relay.OpenResultCodes())+4)
	push := func(name string, value float64, tags map[string]string) {
		metrics = append(metrics, &agent.Metric{Name: name, NumValue: &value, TsNs: tsNs, Tags: tags})
	}
	parentConnected := 0.0
	if stats.HasParent {
		parentConnected = 1
	}
	push(MetricParentConnected, parentConnected, nil)
	push(MetricChildren, float64(stats.Children), nil)
	push(MetricStreamsActive, float64(stats.ActiveStreams), nil)
	push(MetricStreamsTotal, float64(stats.StreamsTotal), nil)
	// open_total 始终输出全部固定 result 标签（零值也上报），序列数有界且稳定。
	for _, result := range relay.OpenResultCodes() {
		push(MetricOpenTotal, float64(stats.OpenResults[result]), map[string]string{tagOpenResult: result})
	}
	push(MetricDialFailures, float64(stats.DialFailures), nil)
	push(MetricReconnects, float64(stats.Reconnects), nil)
	push(MetricFailovers, float64(stats.Failovers), nil)
	push(MetricActiveUplinkPriority, float64(stats.ActiveUplinkPriority), nil)
	push(MetricThrottleEvents, float64(stats.ThrottleEvents), nil)
	push(MetricIdleTimeouts, float64(stats.IdleTimeouts), nil)
	push(MetricBytesRxTotal, float64(stats.BytesRx), nil)
	push(MetricBytesTxTotal, float64(stats.BytesTx), nil)
	return metrics
}

// telemetryPushFunc 与 sdk.PushMetricsData 同签名，测试可注入假推送。
type telemetryPushFunc func(pluginName, version string, attr map[string]string, data *agent.MetricsData) error

// telemetryReporter 是运行态指标周期上报器。
type telemetryReporter struct {
	interval time.Duration
	stats    func() relay.Stats
	now      func() time.Time
	push     telemetryPushFunc
	log      *slog.Logger
}

// newTelemetryReporter 构造上报器；telemetry.enabled=false 返回 (nil, nil)，
// 由调用方跳过 goroutine/ticker/SDK 初始化（默认关零开销）。
func newTelemetryReporter(
	cfg config.Config,
	stats func() relay.Stats,
	log *slog.Logger,
) (*telemetryReporter, error) {
	if !cfg.Telemetry.Enabled {
		return nil, nil
	}
	interval, err := time.ParseDuration(cfg.Telemetry.PushInterval)
	if err != nil || interval <= 0 {
		return nil, fmt.Errorf("telemetry.push_interval: invalid duration %q", cfg.Telemetry.PushInterval)
	}
	if log == nil {
		log = slog.Default()
	}
	return &telemetryReporter{
		interval: interval,
		stats:    stats,
		now:      time.Now,
		push:     sdk.PushMetricsData,
		log:      log,
	}, nil
}

// startTelemetry 在开启遥测时启动上报 goroutine；关闭时直接返回，不建 goroutine/ticker。
func startTelemetry(ctx context.Context, cfg config.Config, stats func() relay.Stats, log *slog.Logger) error {
	reporter, err := newTelemetryReporter(cfg, stats, log)
	if err != nil {
		return err
	}
	if reporter == nil {
		return nil
	}
	go reporter.run(ctx)
	return nil
}

// run 立即推一次并随后按 interval 周期推送，直到 ctx 取消。
func (r *telemetryReporter) run(ctx context.Context) {
	r.pushOnce()
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.pushOnce()
		}
	}
}

// pushOnce 抓取一次节点快照并经 SDK 指标通道上报；失败只记日志不中断中继转发。
func (r *telemetryReporter) pushOnce() {
	stats := r.stats()
	tsNs := uint64(r.now().UnixNano())
	metrics := buildRelayMetrics(stats, tsNs)
	data := &agent.MetricsData{
		TsNs: tsNs,
		Groups: []*agent.MetricGroup{
			{Name: PluginName, Metrics: metrics},
		},
	}
	if err := r.push(PluginName, PluginVersion, map[string]string{}, data); err != nil {
		r.log.Error("relay telemetry push failed", "err", err)
		return
	}
	r.log.Debug("relay telemetry pushed", "metrics", len(metrics), "node_id", stats.NodeID)
}
