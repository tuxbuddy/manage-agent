package metrics

import (
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// Sample 是一个无标签的采样点，供主机指标与自监控样本在
// Prometheus 拉取面与控制面上报之间复用同一份取数实现。
type Sample struct {
	Name  string
	Value float64
}

// TelemetrySnapshot 是插件遥测管道的自监控快照（拉取式 source 载荷）。
type TelemetrySnapshot struct {
	Dropped        map[string]map[string]int64 // tier → reason → count
	Spooled        map[string]map[string]int64
	Replayed       map[string]int64 // tier → count
	ReplayFailed   map[string]int64
	UploadFailures map[string]int64
	QueueDepth     map[string]int // tier → 内存队列当前深度
	SpoolItems     int64
	SpoolBytes     int64
}

// OutboxSnapshot 是结果 Outbox 的快照。
type OutboxSnapshot struct {
	Pending      int64
	Acked        int64
	Exhausted    int64
	ReplaySent   int64 // Dispatcher 补发成功累计
	ReplayFailed int64
}

// PluginSnapshot 是单个插件的状态快照。
type PluginSnapshot struct {
	Name         string
	Enabled      bool
	State        string // idle/running/backoff/crashloop/failed/disabled/...
	RestartCount int
	LastRunUnix  int64 // 0 = 从未运行
}

// SmallDataSnapshot 是旧 TCP 小数据上报器的累计计数（按连接代际重置）。
type SmallDataSnapshot struct {
	Sent       uint64
	AckSuccess uint64
	AckFail    uint64
	Retry      uint64
	Drop       uint64
	QueueDrop  uint64
	QueueDepth uint64
}

// LargeDataSnapshot 是旧 TCP 大数据上报器的累计计数（按连接代际重置）。
type LargeDataSnapshot struct {
	SessionsStarted  uint64
	SessionsFinished uint64
	SessionsFailed   uint64
	OversizeDropped  uint64
	FramesResent     uint64
	RestartsReceived uint64
}

// 拉取式 source：仅在 scrape 时执行；未注册（nil）时对应系列整体缺席，
// 用「缺席」表达功能未启用，而不是伪装成 0。
var (
	sourceMu     sync.RWMutex
	hostSrc      func() []Sample
	telSrc       func() TelemetrySnapshot
	outboxSrc    func() OutboxSnapshot
	cmdQueueSrc  func() int
	pluginSrc    func() []PluginSnapshot
	smallDataSrc func() SmallDataSnapshot
	largeDataSrc func() LargeDataSnapshot
)

// SetHostSource 注册主机 /proc 采样源（httpreport.NewHostSource）。
func SetHostSource(f func() []Sample) {
	sourceMu.Lock()
	hostSrc = f
	sourceMu.Unlock()
}

// SetTelemetrySource 注册插件遥测管道快照源。
func SetTelemetrySource(f func() TelemetrySnapshot) {
	sourceMu.Lock()
	telSrc = f
	sourceMu.Unlock()
}

// SetOutboxSource 注册结果 Outbox 快照源。
func SetOutboxSource(f func() OutboxSnapshot) {
	sourceMu.Lock()
	outboxSrc = f
	sourceMu.Unlock()
}

// SetCommandQueueSource 注册命令队列深度取数源（len(queue)）。
func SetCommandQueueSource(f func() int) {
	sourceMu.Lock()
	cmdQueueSrc = f
	sourceMu.Unlock()
}

// SetPluginSource 注册插件状态快照源。
func SetPluginSource(f func() []PluginSnapshot) {
	sourceMu.Lock()
	pluginSrc = f
	sourceMu.Unlock()
}

// SetSmallDataSource 注册旧 TCP 小数据上报器计数源。
func SetSmallDataSource(f func() SmallDataSnapshot) {
	sourceMu.Lock()
	smallDataSrc = f
	sourceMu.Unlock()
}

// SetLargeDataSource 注册旧 TCP 大数据上报器计数源。
func SetLargeDataSource(f func() LargeDataSnapshot) {
	sourceMu.Lock()
	largeDataSrc = f
	sourceMu.Unlock()
}

func readSources() (host func() []Sample, tel func() TelemetrySnapshot, ob func() OutboxSnapshot,
	cmdQ func() int, plug func() []PluginSnapshot, small func() SmallDataSnapshot, large func() LargeDataSnapshot,
) {
	sourceMu.RLock()
	defer sourceMu.RUnlock()
	return hostSrc, telSrc, outboxSrc, cmdQueueSrc, pluginSrc, smallDataSrc, largeDataSrc
}

// --- 拉取式采集器：Describe 声明固定名字（基数由标签值约束），Collect 时才取数 ---

var (
	descTelemetryDropped = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "telemetry_dropped_total"),
		"插件遥测按层级丢弃的累计条数，按层级与原因划分。", []string{"tier", "reason"}, nil)
	descTelemetrySpooled = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "telemetry_spooled_total"),
		"插件遥测溢出/上传失败落盘 spool 的累计条数。", []string{"tier", "reason"}, nil)
	descTelemetryReplayed = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "telemetry_replayed_total"),
		"插件遥测 spool 补发累计条数，按层级与结果划分。", []string{"tier", "result"}, nil)
	descTelemetryUploadFailures = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "telemetry_upload_failures_total"),
		"插件遥测上传失败尝试累计次数，按层级划分。", []string{"tier"}, nil)
	descTelemetryQueueDepth = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "telemetry_queue_depth"),
		"插件遥测内存队列当前深度，按层级划分。", []string{"tier"}, nil)
	descTelemetrySpoolItems = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "telemetry_spool_items"),
		"插件遥测磁盘 spool 当前积压条数。", nil, nil)
	descTelemetrySpoolBytes = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "telemetry_spool_bytes"),
		"插件遥测磁盘 spool 当前积压字节数。", nil, nil)

	descOutboxEntries = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "outbox_entries"),
		"结果 Outbox 当前条目数，按状态划分（pending/acked/exhausted）。", []string{"state"}, nil)
	descOutboxReplay = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "outbox_replay_total"),
		"Outbox 补发循环的累计投递次数，按结果划分。", []string{"result"}, nil)

	descCommandQueueDepth = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "command_queue_depth"),
		"命令任务队列当前深度。", nil, nil)

	descPluginEnabled = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "plugin_enabled"),
		"插件是否启用（1/0）。", []string{"plugin"}, nil)
	descPluginState = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "plugin_state"),
		"插件状态 one-hot（0/1），状态取自有界枚举。", []string{"plugin", "state"}, nil)
	descPluginRestarts = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "plugin_restarts_total"),
		"插件守护进程累计重启次数。", []string{"plugin"}, nil)
	descPluginLastRun = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "plugin_last_run_timestamp_seconds"),
		"插件最近一次执行的 Unix 时间戳（秒）；0=从未执行。", []string{"plugin"}, nil)

	descSmallDataTotal = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "legacy_small_data_total"),
		"旧 TCP 小数据上报器累计计数，按事件划分（连接代际重置）。", []string{"event"}, nil)
	descSmallDataQueueDepth = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "legacy_small_data_queue_depth"),
		"旧 TCP 小数据待发队列当前深度。", nil, nil)

	descLargeDataTotal = prometheus.NewDesc(
		prometheus.BuildFQName(Namespace, "", "legacy_large_data_total"),
		"旧 TCP 大数据上报器累计计数，按事件划分（连接代际重置）。", []string{"event"}, nil)
)

// pluginStates 是插件状态 one-hot 的有界枚举（与 internal/plugin 的
// DaemonState* / Snapshot 状态对齐）；未知状态折叠为 other。
var pluginStates = map[string]struct{}{
	"idle": {}, "running": {}, "backoff": {}, "crashloop": {}, "failed": {}, "disabled": {},
}

func pluginStateLabel(state string) string {
	if _, ok := pluginStates[state]; ok {
		return state
	}
	return "other"
}

type telemetryCollector struct{}

func (c *telemetryCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descTelemetryDropped
	ch <- descTelemetrySpooled
	ch <- descTelemetryReplayed
	ch <- descTelemetryUploadFailures
	ch <- descTelemetryQueueDepth
	ch <- descTelemetrySpoolItems
	ch <- descTelemetrySpoolBytes
}

func (c *telemetryCollector) Collect(ch chan<- prometheus.Metric) {
	_, tel, _, _, _, _, _ := readSources()
	if tel == nil {
		return
	}
	s := tel()
	for tier, reasons := range s.Dropped {
		for reason, n := range reasons {
			ch <- prometheus.MustNewConstMetric(descTelemetryDropped, prometheus.CounterValue, float64(n), tier, reason)
		}
	}
	for tier, reasons := range s.Spooled {
		for reason, n := range reasons {
			ch <- prometheus.MustNewConstMetric(descTelemetrySpooled, prometheus.CounterValue, float64(n), tier, reason)
		}
	}
	for tier, n := range s.Replayed {
		ch <- prometheus.MustNewConstMetric(descTelemetryReplayed, prometheus.CounterValue, float64(n), tier, "success")
	}
	for tier, n := range s.ReplayFailed {
		ch <- prometheus.MustNewConstMetric(descTelemetryReplayed, prometheus.CounterValue, float64(n), tier, "failed")
	}
	for tier, n := range s.UploadFailures {
		ch <- prometheus.MustNewConstMetric(descTelemetryUploadFailures, prometheus.CounterValue, float64(n), tier)
	}
	for tier, n := range s.QueueDepth {
		ch <- prometheus.MustNewConstMetric(descTelemetryQueueDepth, prometheus.GaugeValue, float64(n), tier)
	}
	ch <- prometheus.MustNewConstMetric(descTelemetrySpoolItems, prometheus.GaugeValue, float64(s.SpoolItems))
	ch <- prometheus.MustNewConstMetric(descTelemetrySpoolBytes, prometheus.GaugeValue, float64(s.SpoolBytes))
}

type outboxCollector struct{}

func (c *outboxCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descOutboxEntries
	ch <- descOutboxReplay
}

func (c *outboxCollector) Collect(ch chan<- prometheus.Metric) {
	_, _, ob, _, _, _, _ := readSources()
	if ob == nil {
		return
	}
	s := ob()
	ch <- prometheus.MustNewConstMetric(descOutboxEntries, prometheus.GaugeValue, float64(s.Pending), "pending")
	ch <- prometheus.MustNewConstMetric(descOutboxEntries, prometheus.GaugeValue, float64(s.Acked), "acked")
	ch <- prometheus.MustNewConstMetric(descOutboxEntries, prometheus.GaugeValue, float64(s.Exhausted), "exhausted")
	ch <- prometheus.MustNewConstMetric(descOutboxReplay, prometheus.CounterValue, float64(s.ReplaySent), "success")
	ch <- prometheus.MustNewConstMetric(descOutboxReplay, prometheus.CounterValue, float64(s.ReplayFailed), "failed")
}

type commandQueueCollector struct{}

func (c *commandQueueCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descCommandQueueDepth
}

func (c *commandQueueCollector) Collect(ch chan<- prometheus.Metric) {
	_, _, _, cmdQ, _, _, _ := readSources()
	if cmdQ == nil {
		return
	}
	ch <- prometheus.MustNewConstMetric(descCommandQueueDepth, prometheus.GaugeValue, float64(cmdQ()))
}

type pluginCollector struct{}

func (c *pluginCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descPluginEnabled
	ch <- descPluginState
	ch <- descPluginRestarts
	ch <- descPluginLastRun
}

func (c *pluginCollector) Collect(ch chan<- prometheus.Metric) {
	_, _, _, _, plug, _, _ := readSources()
	if plug == nil {
		return
	}
	for _, p := range plug() {
		if p.Name == "" {
			continue
		}
		enabled := 0.0
		if p.Enabled {
			enabled = 1
		}
		ch <- prometheus.MustNewConstMetric(descPluginEnabled, prometheus.GaugeValue, enabled, p.Name)
		for _, state := range []string{"idle", "running", "backoff", "crashloop", "failed", "disabled"} {
			v := 0.0
			if pluginStateLabel(p.State) == state {
				v = 1
			}
			ch <- prometheus.MustNewConstMetric(descPluginState, prometheus.GaugeValue, v, p.Name, state)
		}
		if pluginStateLabel(p.State) == "other" {
			ch <- prometheus.MustNewConstMetric(descPluginState, prometheus.GaugeValue, 1, p.Name, "other")
		}
		ch <- prometheus.MustNewConstMetric(descPluginRestarts, prometheus.CounterValue, float64(p.RestartCount), p.Name)
		ch <- prometheus.MustNewConstMetric(descPluginLastRun, prometheus.GaugeValue, float64(p.LastRunUnix), p.Name)
	}
}

type smallDataCollector struct{}

func (c *smallDataCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descSmallDataTotal
	ch <- descSmallDataQueueDepth
}

func (c *smallDataCollector) Collect(ch chan<- prometheus.Metric) {
	_, _, _, _, _, small, _ := readSources()
	if small == nil {
		return
	}
	s := small()
	for event, n := range map[string]uint64{
		"sent": s.Sent, "ack_success": s.AckSuccess, "ack_fail": s.AckFail,
		"retry": s.Retry, "drop": s.Drop, "queue_drop": s.QueueDrop,
	} {
		ch <- prometheus.MustNewConstMetric(descSmallDataTotal, prometheus.CounterValue, float64(n), event)
	}
	ch <- prometheus.MustNewConstMetric(descSmallDataQueueDepth, prometheus.GaugeValue, float64(s.QueueDepth))
}

type largeDataCollector struct{}

func (c *largeDataCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descLargeDataTotal
}

func (c *largeDataCollector) Collect(ch chan<- prometheus.Metric) {
	_, _, _, _, _, _, large := readSources()
	if large == nil {
		return
	}
	s := large()
	for event, n := range map[string]uint64{
		"session_started": s.SessionsStarted, "session_finished": s.SessionsFinished,
		"session_failed": s.SessionsFailed, "oversize_dropped": s.OversizeDropped,
		"frames_resent": s.FramesResent, "restart_received": s.RestartsReceived,
	} {
		ch <- prometheus.MustNewConstMetric(descLargeDataTotal, prometheus.CounterValue, float64(n), event)
	}
}

// --- 主机指标：scrape 时读 /proc（复用 httpreport 的采集实现） ---

// hostMetricDescs 把控制面上报的样本名映射为规范化的 Prometheus 指标
// （统一单位：KB → bytes，累计量用 counter）。未登记的样本名不进入指标面。
var hostMetricDescs = map[string]*prometheus.Desc{
	"cpu_usage": prometheus.NewDesc(Namespace+"_host_cpu_usage_percent",
		"主机 CPU 使用率（%，窗口自上次采样）。", nil, nil),
	"load1":         prometheus.NewDesc(Namespace+"_host_load1", "主机 1 分钟负载。", nil, nil),
	"load5":         prometheus.NewDesc(Namespace+"_host_load5", "主机 5 分钟负载。", nil, nil),
	"load15":        prometheus.NewDesc(Namespace+"_host_load15", "主机 15 分钟负载。", nil, nil),
	"mem_total_kb":  prometheus.NewDesc(Namespace+"_host_mem_total_bytes", "主机内存总量（字节）。", nil, nil),
	"mem_used_kb":   prometheus.NewDesc(Namespace+"_host_mem_used_bytes", "主机已用内存（字节）。", nil, nil),
	"mem_usage":     prometheus.NewDesc(Namespace+"_host_mem_usage_percent", "主机内存使用率（%）。", nil, nil),
	"disk_total_kb": prometheus.NewDesc(Namespace+"_host_disk_total_bytes", "根文件系统总量（字节）。", nil, nil),
	"disk_used_kb":  prometheus.NewDesc(Namespace+"_host_disk_used_bytes", "根文件系统已用（字节）。", nil, nil),
	"disk_usage":    prometheus.NewDesc(Namespace+"_host_disk_usage_percent", "根文件系统使用率（%）。", nil, nil),
	"net_rx_bytes":  prometheus.NewDesc(Namespace+"_host_net_rx_bytes_total", "主机网络累计接收字节。", nil, nil),
	"net_tx_bytes":  prometheus.NewDesc(Namespace+"_host_net_tx_bytes_total", "主机网络累计发送字节。", nil, nil),
	"cpu_count":     prometheus.NewDesc(Namespace+"_host_cpu_count", "主机 CPU 核数。", nil, nil),
}

// hostValue 把样本值换算为指标单位（KB → bytes）。
func hostValue(name string, v float64) float64 {
	switch name {
	case "mem_total_kb", "mem_used_kb", "disk_total_kb", "disk_used_kb":
		return v * 1024
	default:
		return v
	}
}

// hostCounter 标记哪些主机指标是累计量（用 counter 语义暴露）。
func hostCounter(name string) bool {
	return name == "net_rx_bytes" || name == "net_tx_bytes"
}

type hostCollector struct{}

func (c *hostCollector) Describe(ch chan<- *prometheus.Desc) {
	// 动态构造的 Desc 走 unchecked 注册：Describe 留空，Collect 输出即事实。
}

func (c *hostCollector) Collect(ch chan<- prometheus.Metric) {
	src, _, _, _, _, _, _ := readSources()
	if src == nil {
		return
	}
	for _, s := range src() {
		desc, ok := hostMetricDescs[s.Name]
		if !ok {
			continue
		}
		valueType := prometheus.GaugeValue
		if hostCounter(s.Name) {
			valueType = prometheus.CounterValue
		}
		ch <- prometheus.MustNewConstMetric(desc, valueType, hostValue(s.Name, s.Value))
	}
}
