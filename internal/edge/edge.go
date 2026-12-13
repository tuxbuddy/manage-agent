// Package edge 实现边缘节点离线自治（manage-agent#43）。
//
// 断线期间节点不再空转：
//   - 离线探测（Tracker）：控制面心跳/轮询失败连击即判定离线，记录
//     离线窗口起止——纯观测，随心跳 edge 块与 manage_agent_edge_* 指标
//     上报（HTTP 控制面模式下始终启用，不受 edge.enabled 影响）；
//   - 本地计划（Runner）：edge.enabled 时，离线窗口内按本地策略执行
//     只读采集/诊断（collect_metric / diag_snapshot），结果落遥测
//     spool，恢复后走既有限速补发链路；
//   - 本地策略（CheckOfflineAction）：离线窗口只放行只读动作白名单，
//     变更类动作一律拒绝——与 #29 的 DENIED_BY_LOCAL_POLICY 语义一致。
//
// 依赖方向：httpreport → edge；edge 只依赖 config/policy/logx 与标准库，
// 结果写盘通过注入的 Sink 完成，不反向依赖 httpreport。
package edge

import (
	"sync"
	"time"
)

// Status 是离线窗口与本地计划的观测快照（心跳 edge 块与指标共用）。
// JSON 字段即心跳 edge 块的线上形态。
type Status struct {
	// Offline 当前是否离线。
	Offline bool `json:"offline"`
	// OfflineSince 离线窗口起点（Unix 秒）；在线时为 0（omitempty 省略）。
	OfflineSince int64 `json:"offline_since,omitempty"`
	// OfflineWindowsTotal 累计打开过的离线窗口数。
	OfflineWindowsTotal int64 `json:"offline_windows_total"`
	// LastWindowStart / LastWindowEnd 是最近一次离线窗口的起止
	// （Unix 秒）；窗口进行中 End 为 0。
	LastWindowStart int64 `json:"last_window_start,omitempty"`
	LastWindowEnd   int64 `json:"last_window_end,omitempty"`
	// LocalPlanRunsTotal 是本地计划累计执行次数（含成功/拒绝/失败）。
	LocalPlanRunsTotal int64 `json:"local_plan_runs_total"`
	// ReplayedTotal 是恢复后遥测 spool 累计补发条数（由接线方从
	// PluginReporter 快照填充）。
	ReplayedTotal int64 `json:"replayed_total"`
}

// PlanRunStat 是单条本地计划的分结果计数（result ∈ ok/denied/error，
// 有界枚举；plan 名来自配置，与 plugin 指标同量级的有界基数）。
type PlanRunStat struct {
	Plan   string `json:"plan"`
	Result string `json:"result"`
	Count  int64  `json:"count"`
}

// Snapshot 是指标拉取面的完整快照：离线状态 + 分计划执行计数。
type Snapshot struct {
	Status   Status
	PlanRuns []PlanRunStat
}

const (
	// ResultOk 计划执行成功（结果已落 spool 或插件数据已入管道）。
	ResultOk = "ok"
	// ResultDenied 被只读白名单或本地策略拒绝（数据没动，只计数）。
	ResultDenied = "denied"
	// ResultError 执行或落盘失败。
	ResultError = "error"
)

// defaultOfflineThreshold 是离线判定的失败连击缺省阈值。
const defaultOfflineThreshold = 3

// Tracker 探测控制面可达性并维护离线窗口状态。
// 所有方法并发安全；零值不可用，请用 NewTracker 构造。
type Tracker struct {
	mu        sync.Mutex
	threshold int // 连续失败 N 次判定离线
	failures  int
	offline   bool
	since     int64 // 当前窗口起点（Unix 秒；在线为 0）
	lastStart int64 // 最近一次窗口起点（窗口关闭后仍保留）
	lastEnd   int64 // 最近一次窗口终点（进行中为 0）
	windows   int64 // 累计打开的窗口数
	now       func() time.Time
}

// NewTracker 构造探测器；threshold<=0 取缺省 3。
func NewTracker(threshold int) *Tracker {
	if threshold <= 0 {
		threshold = defaultOfflineThreshold
	}
	return &Tracker{threshold: threshold, now: time.Now}
}

// Record 上报一次控制面探测结果。reachable=true 清零失败连击并在
// 离线时关闭当前窗口；false 累计连击，达到阈值打开新窗口。
// 语义按「传输可达性」判定：收到 HTTP 响应即为可达（401/业务错误
// 不算离线——节点连得上控制面，只是被拒）。
func (t *Tracker) Record(reachable bool) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if reachable {
		t.failures = 0
		if t.offline {
			// 关闭窗口：终点记当前时间，起点保留在 lastStart 供上报。
			t.offline = false
			t.lastEnd = t.now().Unix()
			t.since = 0
		}
		return
	}
	t.failures++
	if !t.offline && t.failures >= t.threshold {
		t.offline = true
		t.since = t.now().Unix()
		t.lastStart = t.since
		t.lastEnd = 0
		t.windows++
	}
}

// Offline 报告当前是否处于离线窗口。
func (t *Tracker) Offline() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.offline
}

// Status 返回离线窗口快照（LocalPlanRunsTotal/ReplayedTotal 由接线方填充）。
func (t *Tracker) Status() Status {
	if t == nil {
		return Status{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return Status{
		Offline:             t.offline,
		OfflineSince:        t.since,
		OfflineWindowsTotal: t.windows,
		LastWindowStart:     t.lastStart,
		LastWindowEnd:       t.lastEnd,
	}
}

// ---- 指标拉取面：scrape 时读 SnapshotSource（未接线时缺席 = 未启用） ----

var (
	sourceMu sync.RWMutex
	sourceFn func() Snapshot
)

// SetSnapshotSource 注册指标与心跳共用的快照源（httpreport 接线时调用）。
func SetSnapshotSource(fn func() Snapshot) {
	sourceMu.Lock()
	sourceFn = fn
	sourceMu.Unlock()
}

// SourceWired 报告快照源是否已接线（指标以缺席表达未启用）。
func SourceWired() bool {
	sourceMu.RLock()
	defer sourceMu.RUnlock()
	return sourceFn != nil
}

// SnapshotSource 返回当前快照；未接线返回零值。
func SnapshotSource() Snapshot {
	sourceMu.RLock()
	fn := sourceFn
	sourceMu.RUnlock()
	if fn == nil {
		return Snapshot{}
	}
	return fn()
}
