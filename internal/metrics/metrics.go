// Package metrics 提供 manage-agent 的本地 Prometheus 指标面（拉取式 /metrics）。
//
// 设计对齐两处既有约定：华佗（huatuo）的「拉取式 + 事件驱动 + 有界基数」，
// 与本套件 manage-service 的 oekit/metrics 门面（低基数 label、*_total 命名）。
// 开销纪律：
//
//   - 热路径只有 Counter/Histogram 的原子自增与 Observe：无新增 goroutine、
//     无每事件分配、无跨组件锁；
//   - 快照类指标（遥测管道 / outbox / 插件 / 命令队列 / 旧 TCP 计数器）走
//     拉取式 source 闭包，仅在 scrape 时执行，平时零成本；
//   - label 只允许有界枚举（op / result / tier / state / event），禁止 pid、
//     路径、任务 id 等高基数维度进入指标；
//   - 端点缺省仅监听 127.0.0.1，bind 失败降级为日志，不影响 agent 主职责。
package metrics

import (
	"strings"
	"sync"
	"time"

	ekitmetrics "github.com/oekit/metrics"
	"github.com/prometheus/client_golang/prometheus"
)

// Namespace 是全部 agent 指标的前缀。
const Namespace = "manage_agent"

// 事件式计数器 / 直方图：热路径直接引用，仅做原子自增与 Observe。
var (
	// CPRequests 是控制面 HTTP 请求累计次数（op 见 CPOp，result=success/error）。
	CPRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: Namespace,
		Name:      "control_plane_requests_total",
		Help:      "控制面 HTTP 请求累计次数，按操作与结果划分。",
	}, []string{"op", "result"})

	// CPDuration 是控制面单次请求耗时（含连接复用下的读写时间）。
	CPDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: Namespace,
		Name:      "control_plane_request_duration_seconds",
		Help:      "控制面单次 HTTP 请求耗时分布（秒）。",
		Buckets:   []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30},
	}, []string{"op"})

	// CommandsTotal 是命令任务执行结果计数（result 见 StatusResult）。
	CommandsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: Namespace,
		Name:      "commands_total",
		Help:      "命令任务执行结果累计次数，按结果状态划分。",
	}, []string{"result"})

	// CommandDuration 是命令执行耗时（不含回传；被策略拒绝的任务不计入）。
	CommandDuration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Namespace: Namespace,
		Name:      "command_duration_seconds",
		Help:      "命令执行耗时分布（秒），不含结果回传。",
		Buckets:   []float64{.1, .25, .5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600, 900},
	})

	// CommandsRunning 是正在执行的命令数（worker 并发度的实时值）。
	CommandsRunning = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: Namespace,
		Name:      "commands_running",
		Help:      "当前正在执行的命令任务数。",
	})

	// OpsTasksTotal 是运维任务执行结果计数。
	OpsTasksTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: Namespace,
		Name:      "ops_tasks_total",
		Help:      "运维任务执行结果累计次数，按结果状态划分。",
	}, []string{"result"})

	// OpsTaskDuration 是运维任务执行耗时（ops 超时上限可达 10 分钟）。
	OpsTaskDuration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Namespace: Namespace,
		Name:      "ops_task_duration_seconds",
		Help:      "运维任务执行耗时分布（秒）。",
		Buckets:   []float64{.1, .5, 1, 5, 15, 60, 300, 900, 1800},
	})

	// MetricsPushTotal 是主机指标样本上报控制面的累计次数。
	MetricsPushTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: Namespace,
		Name:      "metrics_push_total",
		Help:      "主机与自监控样本上报控制面的累计次数，按结果划分。",
	}, []string{"result"})

	// ProcessTopKPushTotal 是进程级 Top-K 快照上报控制面的累计次数，按结果划分。
	ProcessTopKPushTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: Namespace,
		Name:      "process_top_k_push_total",
		Help:      "进程级 Top-K 快照上报控制面的累计次数，按结果划分。",
	}, []string{"result"})

	MetricsPushDropped = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: Namespace,
		Name:      "metrics_push_dropped_samples_total",
		Help:      "主机指标待发队列因容量、注册身份变化、过期或损坏而移除的样本总数，按原因划分。",
	}, []string{"reason"})

	// MetricsPushPending 是队列中尚未取得确认的样本数。
	MetricsPushPending = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: Namespace,
		Name:      "metrics_push_pending",
		Help:      "待确认的主机样本数，包括磁盘队列正在发送的批次。",
	})

	// InventoryUploadsTotal 是清单上报的尝试计数。
	InventoryUploadsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: Namespace,
		Name:      "inventory_uploads_total",
		Help:      "软件包/资产清单上报尝试累计次数，按结果划分。",
	}, []string{"result"})

	// InventoryDuration 是单轮清单采集+上报的耗时（采集含 rpm -qa 等重操作）。
	InventoryDuration = prometheus.NewHistogram(prometheus.HistogramOpts{
		Namespace: Namespace,
		Name:      "inventory_collection_duration_seconds",
		Help:      "单轮清单采集与上报的耗时分布（秒）。",
		Buckets:   []float64{.5, 1, 2.5, 5, 10, 30, 60, 300},
	})

	// InventoryLastSuccess 是最近一次清单上报成功的 Unix 秒。
	InventoryLastSuccess = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: Namespace,
		Name:      "inventory_last_success_timestamp_seconds",
		Help:      "最近一次清单上报成功的 Unix 时间戳（秒）。",
	})

	// SelfupdateRoundsTotal 是自助升级轮询轮次计数（result=ok/error）。
	SelfupdateRoundsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: Namespace,
		Name:      "selfupdate_rounds_total",
		Help:      "自助升级轮询轮次累计次数，按结果划分。",
	}, []string{"result"})

	// SelfupdateUpdatesTotal 是二进制替换成功（待 supervisor 重启）的次数。
	SelfupdateUpdatesTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: Namespace,
		Name:      "selfupdate_updates_total",
		Help:      "自助升级完成二进制替换的累计次数。",
	})

	// VersionInfo 是 agent 版本信息（值恒为 1，版本走 label）。
	VersionInfo = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: Namespace,
		Name:      "version_info",
		Help:      "agent 版本信息（值恒为 1）。",
	}, []string{"version"})

	// TelemetryUploadDuration 是插件遥测单条上传耗时（含重试总时长）。
	TelemetryUploadDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: Namespace,
		Name:      "telemetry_upload_duration_seconds",
		Help:      "插件遥测单条消息上传耗时分布（秒，含预算内重试）。",
		Buckets:   []float64{.01, .05, .1, .25, .5, 1, 2.5, 5, 10, 30},
	}, []string{"tier"})

	// BPFStreamLocalRecords 是常驻插件 stdout 本地记录（probe.status /
	// *.stats 等）累计条数（manage-agent#81，D3-A）：本地记录不进控制面
	// 事件表，只在本地指标面/结构化日志留痕；plugin 标签来自受管插件配置，
	// 基数有界。
	BPFStreamLocalRecords = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: Namespace,
		Name:      "bpf_stream_local_records_total",
		Help:      "常驻插件 stdout 本地记录（probe.status/*.stats 等）累计条数，按插件划分。",
	}, []string{"plugin"})
)

// ObserveCP 记录一次控制面请求（op 由 CPOp 归类，保证基数有界）。
func ObserveCP(op string, d time.Duration, err error) {
	result := "error"
	if err == nil {
		result = "success"
	}
	CPRequests.WithLabelValues(op, result).Inc()
	CPDuration.WithLabelValues(op).Observe(d.Seconds())
}

// ObserveCommand 记录一条命令任务结果。
func ObserveCommand(status string, d time.Duration) {
	CommandsTotal.WithLabelValues(StatusResult(status)).Inc()
	if d > 0 {
		CommandDuration.Observe(d.Seconds())
	}
}

// ObserveOps 记录一条运维任务结果。
func ObserveOps(status string, d time.Duration) {
	OpsTasksTotal.WithLabelValues(StatusResult(status)).Inc()
	OpsTaskDuration.Observe(d.Seconds())
}

// ObserveTelemetryUpload 记录一条插件遥测上传耗时。
func ObserveTelemetryUpload(tier string, d time.Duration) {
	TelemetryUploadDuration.WithLabelValues(tier).Observe(d.Seconds())
}

// ObserveBPFStreamLocal 记录一条常驻插件 stdout 本地记录（不进控制面）。
func ObserveBPFStreamLocal(plugin string) {
	if plugin == "" {
		plugin = "unknown"
	}
	BPFStreamLocalRecords.WithLabelValues(plugin).Inc()
}

// StatusResult 把命令/运维的状态串归一为有界枚举：未知值一律折叠成
// "other"，避免控制面新增状态把指标基数打穿。
func StatusResult(status string) string {
	switch status {
	case "success":
		return "success"
	case "failed":
		return "failed"
	case "timeout":
		return "timeout"
	case "denied":
		return "denied"
	case "":
		return "unknown"
	default:
		return "other"
	}
}

// CPOp 把控制面请求路径归类为有界的 op 标签值。未识别的路径折叠为
// "other"（新增端点先在这里登记，而不是让路径本身进指标）。
func CPOp(method, path string) string {
	// 剥离 query/fragment：拉取类端点带 ?limit=N，不能让查询串进入标签。
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	rest, ok := strings.CutPrefix(path, "/api/v1/agents/")
	if !ok {
		return "other"
	}
	segs := strings.Split(strings.Trim(rest, "/"), "/")
	if len(segs) == 0 {
		return "other"
	}
	if segs[0] == "register" {
		return "register"
	}
	if len(segs) < 2 {
		return "other"
	}
	switch segs[1] {
	case "heartbeat":
		return "heartbeat"
	case "repository-configs":
		if len(segs) >= 4 && segs[3] == "ack" {
			return "repository_ack"
		}
		return "repository_configs"
	case "plugin-data":
		return "plugin_data"
	case "command-tasks":
		if len(segs) >= 4 && segs[3] == "result" {
			return "command_result"
		}
		return "command_poll"
	case "ops-tasks":
		if len(segs) >= 4 && segs[3] == "result" {
			return "ops_result"
		}
		return "ops_poll"
	case "inventory":
		return "inventory"
	case "diagnosis-tasks":
		if len(segs) >= 4 && segs[3] == "result" {
			return "diagnosis_result"
		}
		return "diagnosis_poll"
	case "k8s-resources":
		return "k8s_resources"
	case "relay-certificates":
		// 控制面签发的 relay 证书包（manage-service#81：私钥/证书/CRL）。
		return "relay_certificate"
	case "terminal-work":
		return "terminal_poll"
	case "terminal-output":
		return "terminal_output"
	case "file-work":
		return "file_poll"
	case "file-result":
		return "file_result"
	case "metrics":
		return "metrics_push"
	case "topk":
		// 进程级 Top-K 快照上报（manage-service#54 的 agent 面）。
		return "topk_push"
	case "artifacts":
		if method == "GET" {
			return "artifact_download"
		}
		return "artifact_upload"
	default:
		return "other"
	}
}

// allCollectors 返回需要注册到 oekit Registry 的全部采集器。
func allCollectors() []prometheus.Collector {
	return []prometheus.Collector{
		CPRequests, CPDuration,
		CommandsTotal, CommandDuration, CommandsRunning,
		OpsTasksTotal, OpsTaskDuration,
		MetricsPushTotal, MetricsPushPending, MetricsPushDropped,
		ProcessTopKPushTotal,
		InventoryUploadsTotal, InventoryDuration, InventoryLastSuccess,
		SelfupdateRoundsTotal, SelfupdateUpdatesTotal,
		TelemetryUploadDuration,
		BPFStreamLocalRecords,
		VersionInfo,
		&agentSelfCollector{},
		&hostCollector{},
		&telemetryCollector{},
		&outboxCollector{},
		&commandQueueCollector{},
		&pluginCollector{},
		&smallDataCollector{},
		&largeDataCollector{},
	}
}

var initOnce sync.Once

// Init 初始化指标面：装入 oekit 门面（go/process/build 采集器）并注册全部
// agent 指标。幂等；仅在 metrics.enabled=true 时由 main 调用。
func Init(serviceName, version string) {
	initOnce.Do(func() {
		if serviceName == "" {
			serviceName = "manage-agent"
		}
		ekitmetrics.Init(serviceName)
		for _, c := range allCollectors() {
			ekitmetrics.RegisterReuse(ekitmetrics.Registry, c)
		}
		if version != "" {
			VersionInfo.WithLabelValues(version).Set(1)
		}
	})
}
