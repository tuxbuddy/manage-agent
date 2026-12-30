package heartbeat

import (
	"encoding/json"
	"sort"
	"sync"

	ekitmetrics "github.com/oekit/metrics"
	"github.com/prometheus/client_golang/prometheus"
)

// 本地持久化四套机制的统一观测口径（manage-agent#42）。
//
// ReportSpool / PendingQueue / telemetrySpool 此前各自为政：容量口径不同、
// 溢出静默、控制面看不到「丢了 N 条」。本文件是它们的共同观测出口：
//
//   - MechanismStats 是心跳 persistence_stats 块与 /metrics 拉取面共用的
//     快照结构（每套机制一份）；
//   - RegisterStats 让机制在构造时自注册统计源（按名覆盖，进程内通常
//     各只有一个实例），心跳发送与 scrape 时才取数——平时零成本；
//   - RegisterBlock 是可选心跳扩展块的注册口（#43 的 edge 状态用）；
//   - 指标注册进 ekitmetrics.Registry（internal/metrics 同一个抓取面），
//     遵循其「拉取式 source、有界基数」纪律：本包只定义 collector，
//     不改 internal/metrics 的任何文件。
//
// 依赖方向：taskrunner / data / httpreport → 本包；本包只依赖 protocol、
// version 与 prometheus，不反向依赖任何机制包，无环。

// UploadOutcome 仅描述最近一次主机指标请求结束时看到的结果。
// 即使重试被明确拒绝，也不能据此否定更早请求已经写入。
type UploadOutcome struct {
	At      int64  `json:"at"`
	Samples int    `json:"samples"`
	Outcome string `json:"outcome"` // acknowledged, refused, unknown
}

// MechanismStats 是一套持久化机制在某一时刻的容量与丢弃快照。
// JSON 字段即心跳 persistence_stats 块的线上形态，控制面按此查询。
type MechanismStats struct {
	// ScopeAgentID 只约束本进程发出的 HTTP 心跳，零值表示通用机制。
	// 与队列快照同时发布，避免重新注册后把上次采样归到新节点。
	ScopeAgentID uint64 `json:"-"`
	// 仅 host_metrics 提供下列字段。条数按样本计，时间为 Unix 秒。
	Storage       string         `json:"storage,omitempty"`
	OldestAt      int64          `json:"oldest_at,omitempty"`
	LastAckAt     int64          `json:"last_ack_at,omitempty"`
	ReplayedTotal int64          `json:"replayed_total,omitempty"`
	LastUpload    *UploadOutcome `json:"last_upload,omitempty"`
	// Mechanism 机制名（有界枚举）：report_spool | pending_queue | telemetry_spool | host_metrics。
	Mechanism string `json:"mechanism"`
	// LimitEntries / LimitBytes 是显式上限；0 表示该维度不限
	// （如 PendingQueue 不限字节、telemetrySpool 缺省不限条数）。
	LimitEntries int64 `json:"limit_entries,omitempty"`
	LimitBytes   int64 `json:"limit_bytes,omitempty"`
	// UsedEntries / UsedBytes 是当前占用。
	UsedEntries int64 `json:"used_entries"`
	UsedBytes   int64 `json:"used_bytes"`
	// DroppedTotal 是累计丢弃（写入被拒 / 显式放弃，数据没存进去）。
	DroppedTotal int64 `json:"dropped_total"`
	// EvictedTotal 是累计驱逐/淘汰（容量超限淘汰最旧、保留期到期清除）。
	EvictedTotal int64 `json:"evicted_total"`
	// DroppedByType / EvictedByType 按载荷类型细分（report / small_data /
	// events / artifacts …），键为有界枚举；无细分时为空。
	DroppedByType map[string]int64 `json:"dropped_by_type,omitempty"`
	EvictedByType map[string]int64 `json:"evicted_by_type,omitempty"`
	// Degraded 表示该机制已降级（如 telemetrySpool 目录不可创建、退化为
	// 纯内存队列）。必须显式上报，否则可靠性被悄悄降级（#42 验收）。
	Degraded bool `json:"degraded"`
	// Watermark 表示当前用量已达到水位阈值（缺省 80%）——控制面在真正
	// 丢数据之前就能看到「接近上限」。
	Watermark bool `json:"watermark"`
	// RetainSec 是配置的保留期（秒）；0 = 不按时间淘汰。
	RetainSec int64 `json:"retain_sec,omitempty"`
}

const (
	// MechanismReportSpool 是任务结果磁盘 spool（taskrunner.ReportSpool）。
	MechanismReportSpool = "report_spool"
	// MechanismPendingQueue 是未确认小报文内存 LRU 队列（data.PendingQueue）。
	MechanismPendingQueue = "pending_queue"
	// MechanismTelemetrySpool 是插件遥测磁盘 spool（httpreport.telemetrySpool）。
	MechanismTelemetrySpool = "telemetry_spool"
	// MechanismHostMetrics 是 HTTP 主机指标的上报队列。
	MechanismHostMetrics = "host_metrics"

	// DefaultWatermarkPercent 是水位阈值缺省值（用量达上限的 80% 即告警）。
	// 配置 persistence.watermark_percent 可覆盖；越界值按本缺省处理。
	DefaultWatermarkPercent = 80
)

var (
	statsMu      sync.RWMutex
	statsByName  = map[string]func() MechanismStats{}
	blocksMu     sync.RWMutex
	blocksByName = map[string]func() any{}
)

// RegisterStats 注册一套持久化机制的统计源；同名覆盖（机制通常单实例，
// 重复构造以最新为准）。fn 返回快照，取数时机由心跳/scrape 决定。
func RegisterStats(name string, fn func() MechanismStats) {
	if name == "" || fn == nil {
		return
	}
	statsMu.Lock()
	statsByName[name] = fn
	statsMu.Unlock()
}

// UnregisterStats 注销统计源（测试清理用；生产不调用）。
func UnregisterStats(name string) {
	statsMu.Lock()
	delete(statsByName, name)
	statsMu.Unlock()
}

// SnapshotStats 返回全部已注册机制的快照，按机制名排序（稳定上报顺序）。
func SnapshotStats() []MechanismStats {
	statsMu.RLock()
	type entry struct {
		name string
		fn   func() MechanismStats
	}
	entries := make([]entry, 0, len(statsByName))
	for name, fn := range statsByName {
		entries = append(entries, entry{name: name, fn: fn})
	}
	statsMu.RUnlock()
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	out := make([]MechanismStats, 0, len(entries))
	for _, e := range entries {
		st := e.fn()
		if st.Mechanism == "" {
			st.Mechanism = e.name
		}
		out = append(out, st)
	}
	return out
}

// RegisterBlock 注册一个可选的心跳扩展块（如 #43 的 edge 离线窗口状态）；
// 同名覆盖。块值为 nil 时心跳省略该键。
func RegisterBlock(name string, fn func() any) {
	if name == "" || fn == nil {
		return
	}
	blocksMu.Lock()
	blocksByName[name] = fn
	blocksMu.Unlock()
}

// UnregisterBlock 注销扩展块（测试清理用）。
func UnregisterBlock(name string) {
	blocksMu.Lock()
	delete(blocksByName, name)
	blocksMu.Unlock()
}

// Fields 返回随心跳上报的扩展字段：persistence_stats（已注册机制的快照，
// 空则省略）+ 各注册块。HTTP 心跳体与 TCP 心跳 SystemInfo 共用同一份
// 载荷，保证两条通道口径一致。
func Fields() map[string]any { return FieldsForAgent(0) }

// FieldsForAgent 消费快照时按本次 HTTP 请求绑定的节点过滤。
// 本地观测和没有 HTTP 节点 ID 的 TCP 通道仍使用 Fields。
func FieldsForAgent(agentID uint64) map[string]any {
	var out map[string]any
	stats := SnapshotStats()
	if agentID != 0 {
		keep := stats[:0]
		for _, st := range stats {
			if st.ScopeAgentID == 0 || st.ScopeAgentID == agentID {
				keep = append(keep, st)
			}
		}
		stats = keep
	}
	if len(stats) > 0 {
		out = map[string]any{"persistence_stats": stats}
	}
	blocksMu.RLock()
	for name, fn := range blocksByName {
		v := fn()
		if v == nil {
			continue
		}
		if out == nil {
			out = make(map[string]any, 1)
		}
		out[name] = v
	}
	blocksMu.RUnlock()
	return out
}

// SystemInfoJSON 是 TCP 心跳 SystemInfo 字段的载荷（JSON）；无内容时返回
// nil（字段保持缺省，不改变既有帧形态）。
func SystemInfoJSON() []byte {
	fields := Fields()
	if len(fields) == 0 {
		return nil
	}
	b, err := json.Marshal(fields)
	if err != nil {
		return nil
	}
	return b
}

// NormalizeWatermarkPercent 归一水位阈值：<=0 或 >100 取缺省 80。
func NormalizeWatermarkPercent(pct int) int {
	if pct <= 0 || pct > 100 {
		return DefaultWatermarkPercent
	}
	return pct
}

// WatermarkHit 判断用量是否达到水位阈值。limit<=0（该维度不限）恒 false。
// 各机制共用同一判定，保证心跳 flag 与 /metrics gauge 口径一致。
func WatermarkHit(used, limit int64, percent int) bool {
	if limit <= 0 {
		return false
	}
	pct := int64(NormalizeWatermarkPercent(percent))
	return used*100 >= limit*pct
}

// --- /metrics 拉取面：拉取式 collector，scrape 时才读 SnapshotStats ---

var (
	descPersistenceLimitEntries = prometheus.NewDesc(
		prometheus.BuildFQName("manage_agent", "", "persistence_limit_entries"),
		"本地持久化机制的条数上限，按机制划分（0=该维度不限）。", []string{"mechanism"}, nil)
	descPersistenceLimitBytes = prometheus.NewDesc(
		prometheus.BuildFQName("manage_agent", "", "persistence_limit_bytes"),
		"本地持久化机制的字节上限，按机制划分（0=该维度不限）。", []string{"mechanism"}, nil)
	descPersistenceUsedEntries = prometheus.NewDesc(
		prometheus.BuildFQName("manage_agent", "", "persistence_used_entries"),
		"本地持久化机制当前占用条数，按机制划分。", []string{"mechanism"}, nil)
	descPersistenceUsedBytes = prometheus.NewDesc(
		prometheus.BuildFQName("manage_agent", "", "persistence_used_bytes"),
		"本地持久化机制当前占用字节，按机制划分。", []string{"mechanism"}, nil)
	descPersistenceDropped = prometheus.NewDesc(
		prometheus.BuildFQName("manage_agent", "", "persistence_dropped_total"),
		"本地持久化机制累计丢弃条数（写入被拒/显式放弃），按机制与载荷类型划分。",
		[]string{"mechanism", "payload_type"}, nil)
	descPersistenceEvicted = prometheus.NewDesc(
		prometheus.BuildFQName("manage_agent", "", "persistence_evicted_total"),
		"本地持久化机制累计驱逐条数（容量淘汰/保留期清除），按机制与载荷类型划分。",
		[]string{"mechanism", "payload_type"}, nil)
	descPersistenceDegraded = prometheus.NewDesc(
		prometheus.BuildFQName("manage_agent", "", "persistence_degraded"),
		"本地持久化机制是否处于降级模式（1=降级，如 spool 目录不可创建退化为内存）。",
		[]string{"mechanism"}, nil)
	descPersistenceWatermark = prometheus.NewDesc(
		prometheus.BuildFQName("manage_agent", "", "persistence_watermark"),
		"本地持久化机制水位状态（1=用量已达告警阈值，缺省 80% 上限）。",
		[]string{"mechanism"}, nil)
)

// persistenceCollector 把 SnapshotStats 渲染成 Prometheus 序列。
// Describe 声明固定 Desc（基数由 mechanism/payload_type 有界枚举约束），
// Collect 才取数——与 internal/metrics 的 telemetryCollector 同款纪律。
type persistenceCollector struct{}

func (persistenceCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descPersistenceLimitEntries
	ch <- descPersistenceLimitBytes
	ch <- descPersistenceUsedEntries
	ch <- descPersistenceUsedBytes
	ch <- descPersistenceDropped
	ch <- descPersistenceEvicted
	ch <- descPersistenceDegraded
	ch <- descPersistenceWatermark
}

func (persistenceCollector) Collect(ch chan<- prometheus.Metric) {
	for _, st := range SnapshotStats() {
		m := st.Mechanism
		ch <- prometheus.MustNewConstMetric(descPersistenceLimitEntries, prometheus.GaugeValue, float64(st.LimitEntries), m)
		ch <- prometheus.MustNewConstMetric(descPersistenceLimitBytes, prometheus.GaugeValue, float64(st.LimitBytes), m)
		ch <- prometheus.MustNewConstMetric(descPersistenceUsedEntries, prometheus.GaugeValue, float64(st.UsedEntries), m)
		ch <- prometheus.MustNewConstMetric(descPersistenceUsedBytes, prometheus.GaugeValue, float64(st.UsedBytes), m)
		degraded, watermark := 0.0, 0.0
		if st.Degraded {
			degraded = 1
		}
		if st.Watermark {
			watermark = 1
		}
		ch <- prometheus.MustNewConstMetric(descPersistenceDegraded, prometheus.GaugeValue, degraded, m)
		ch <- prometheus.MustNewConstMetric(descPersistenceWatermark, prometheus.GaugeValue, watermark, m)
		for pt, n := range st.DroppedByType {
			ch <- prometheus.MustNewConstMetric(descPersistenceDropped, prometheus.CounterValue, float64(n), m, pt)
		}
		for pt, n := range st.EvictedByType {
			ch <- prometheus.MustNewConstMetric(descPersistenceEvicted, prometheus.CounterValue, float64(n), m, pt)
		}
	}
}

// registerPersistenceMetrics 把 collector 注册进 ekitmetrics.Registry
// （internal/metrics 的 /metrics 端点抓取的就是这个 registry）。包级 init
// 只做一次；RegisterReuse 撞名复用，幂等。
func init() {
	ekitmetrics.RegisterReuse(ekitmetrics.Registry, persistenceCollector{})
}
