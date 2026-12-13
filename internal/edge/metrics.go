package edge

import (
	ekitmetrics "github.com/oekit/metrics"
	"github.com/prometheus/client_golang/prometheus"
)

// 边缘离线自治的 /metrics 拉取面（manage-agent#43）。
//
// 与 internal/heartbeat/persistence.go 同款纪律：拉取式 collector，
// scrape 时才读 SnapshotSource（未接线 = 系列缺席 = 功能未启用）；
// 注册进 ekitmetrics.Registry（internal/metrics 同一个抓取面），
// 不修改 internal/metrics 的任何文件。

var (
	descEdgeOffline = prometheus.NewDesc(
		prometheus.BuildFQName("manage_agent", "", "edge_offline"),
		"节点是否处于离线窗口（1=离线），由控制面探测失败连击判定。", nil, nil)
	descEdgeOfflineSince = prometheus.NewDesc(
		prometheus.BuildFQName("manage_agent", "", "edge_offline_since_timestamp_seconds"),
		"当前离线窗口起点 Unix 时间戳（秒）；在线为 0。", nil, nil)
	descEdgeOfflineWindowsTotal = prometheus.NewDesc(
		prometheus.BuildFQName("manage_agent", "", "edge_offline_windows_total"),
		"累计打开的离线窗口数。", nil, nil)
	descEdgeLocalPlanRuns = prometheus.NewDesc(
		prometheus.BuildFQName("manage_agent", "", "edge_local_plan_runs_total"),
		"离线窗口内本地计划执行累计次数，按计划与结果划分。",
		[]string{"plan", "result"}, nil)
	descEdgeReplayedTotal = prometheus.NewDesc(
		prometheus.BuildFQName("manage_agent", "", "edge_replayed_total"),
		"恢复后遥测 spool 累计补发条数（与 telemetry_replayed_total 同源，edge 视角）。", nil, nil)
)

// collector 把 SnapshotSource 渲染成 Prometheus 序列。
type collector struct{}

func (collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descEdgeOffline
	ch <- descEdgeOfflineSince
	ch <- descEdgeOfflineWindowsTotal
	ch <- descEdgeLocalPlanRuns
	ch <- descEdgeReplayedTotal
}

func (collector) Collect(ch chan<- prometheus.Metric) {
	// 快照源未接线（edge 未装配，如纯 TCP 模式）→ 系列整体缺席，
	// 用「缺席」表达功能未启用（与 internal/metrics 的纪律一致）。
	if !SourceWired() {
		return
	}
	snap := SnapshotSource()
	offline, since := 0.0, 0.0
	if snap.Status.Offline {
		offline = 1
		since = float64(snap.Status.OfflineSince)
	}
	ch <- prometheus.MustNewConstMetric(descEdgeOffline, prometheus.GaugeValue, offline)
	ch <- prometheus.MustNewConstMetric(descEdgeOfflineSince, prometheus.GaugeValue, since)
	ch <- prometheus.MustNewConstMetric(descEdgeOfflineWindowsTotal, prometheus.CounterValue,
		float64(snap.Status.OfflineWindowsTotal))
	ch <- prometheus.MustNewConstMetric(descEdgeReplayedTotal, prometheus.CounterValue,
		float64(snap.Status.ReplayedTotal))
	for _, pr := range snap.PlanRuns {
		ch <- prometheus.MustNewConstMetric(descEdgeLocalPlanRuns, prometheus.CounterValue,
			float64(pr.Count), pr.Plan, pr.Result)
	}
}

// registerMetrics 把 collector 注册进 ekitmetrics.Registry（包级 init
// 只做一次；RegisterReuse 撞名复用，幂等）。
func init() {
	ekitmetrics.RegisterReuse(ekitmetrics.Registry, collector{})
}
