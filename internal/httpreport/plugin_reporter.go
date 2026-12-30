package httpreport

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"math/rand"
	"sync/atomic"
	"time"

	"github.com/oekit/concurrency/ratelimit"
	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
	"github.com/tuxbuddy/manage-agent/internal/metrics"
)

const (
	// pluginQueueDepth 是 metrics 级内存队列深度；溢出时丢最旧保最新
	// （指标可聚合，新值更有价值）并计数。
	pluginQueueDepth = 256
	// eventQueueDepth 是 events 级内存队列深度；溢出落盘 spool，不丢。
	eventQueueDepth = 512
	// artifactQueueDepth 是 artifacts 级内存队列深度；溢出落盘 spool。
	artifactQueueDepth = 64
)

// defaultUploadDeadline / defaultUploadAttempts 是单条消息的总上传时间
// 预算与尝试次数（避免控制面不可用时单条消息长时间占住上传循环）；
// 可通过 TelemetryOptions 按实例覆盖。
const (
	defaultUploadDeadline = 30 * time.Second
	defaultUploadAttempts = 3
)

// telemetryReplayInterval 是 spool 补发循环的周期。抽成变量便于测试注入
// 短周期（生产缺省 5s）。
var telemetryReplayInterval = 5 * time.Second

// TelemetryOptions 是插件遥测管道的可选参数（issue #8）。
// SpoolDir 为空时不启用磁盘 spool：events/artifacts 退化为有界内存队列
// （溢出按丢弃计数）。生产接线应传入 <data_dir>/telemetry/spool。
type TelemetryOptions struct {
	SpoolDir      string
	SpoolMaxBytes int64 // <=0 取 defaultSpoolMaxBytes
	// SpoolLimits 是 #42 的条数上限/保留期/水位配置；SpoolMaxBytes 与
	// Limits.MaxBytes 同时给出时以 Limits.MaxBytes 为准（非零时）。
	SpoolLimits TelemetrySpoolLimits
	// UploadDeadline 是单条消息的总上传时间预算（含重试）；<=0 取默认 30s。
	UploadDeadline time.Duration
	// UploadAttempts 是预算内的尝试次数；<=0 取默认 3。
	UploadAttempts int
	// ReplayRatePerSec 是恢复后 spool 补发限速（条/秒，#43）；
	// <=0 = 不限速（历史行为，逐条连发——直接构造本选项的测试保持原语义）；
	// 生产接线传 persistence.telemetry_spool.replay_rate_per_sec（缺省 20），
	// 避免长断线恢复瞬间的补发突发打爆控制面。
	ReplayRatePerSec int
}

// pendingReport 是队列中的一条插件数据。
type pendingReport struct {
	data      []byte
	taskID    uint64
	recipient uint64
}

// PluginReporter 把 Unix socket 收到的插件原始数据分级转发到 manage-service。
// 与 TCP 模式的 data.Reporter 接口保持一致，便于 datachan.Server 复用。
//
// 上传异步化：Report 按 DataType 分级入队立即返回（metrics/events/
// artifacts 三级通道，各自独立 goroutine 与超时预算，大指标批次不再
// 阻塞关键事件）；metrics 有界丢最旧并计数，events/artifacts 溢出或
// 上传失败落盘 spool、控制面恢复后按优先级补发，原始时间戳不丢失。
type PluginReporter struct {
	client  *Client
	agentID func() uint64
	log     logx.Logger

	metricQ   chan pendingReport
	eventQ    chan pendingReport
	artifactQ chan pendingReport
	spool     *telemetrySpool

	// uploadDeadline / uploadAttempts 是本实例的上传预算（构造时定，
	// 运行期只读，无锁）。
	uploadDeadline time.Duration
	uploadAttempts int

	// dropped_total{data_type, reason}：按层级展开的丢弃计数。
	metricsDroppedOverflow   atomic.Int64 // reason=queue_overflow（丢最旧）
	metricsDroppedUpload     atomic.Int64 // reason=upload_failed
	eventsDroppedOverflow    atomic.Int64 // reason=spool_write_failed（队列满且落盘失败）
	eventsDroppedUpload      atomic.Int64 // reason=spool_write_failed（重试耗尽且落盘失败，未启用 spool 时为 reason=upload_failed）
	artifactsDroppedOverflow atomic.Int64
	artifactsDroppedUpload   atomic.Int64
	// spool / 补发计数。
	eventsSpooledOverflow      atomic.Int64 // reason=queue_overflow → 落盘
	eventsSpooledUploadFail    atomic.Int64 // reason=upload_failed → 落盘
	artifactsSpooledOverflow   atomic.Int64
	artifactsSpooledUploadFail atomic.Int64
	eventsReplayed             atomic.Int64
	artifactsReplayed          atomic.Int64
	eventsReplayFailed         atomic.Int64
	artifactsReplayFailed      atomic.Int64
	// 上传失败次数（每次失败尝试计数）与累计时延（自监控）。
	metricsUploadFailures   atomic.Int64
	eventsUploadFailures    atomic.Int64
	artifactsUploadFailures atomic.Int64
	uploadLatencyNanos      atomic.Int64
	uploadLatencyCount      atomic.Int64

	// replayRate 是补发限速（条/秒，#43）；0 = 不限速。
	replayRate int
	// replayInterval 是补发 tick 周期：构造时捕获 telemetryReplayInterval，
	// 避免 replayLoop goroutine 与测试对包级变量的写产生数据竞争。
	replayInterval time.Duration

	// #42 观测：spool 配置（用于上报 limit）与降级态。
	// degraded=true 表示配置了 SpoolDir 但目录不可创建、退化为纯内存
	// 队列——必须显式随心跳/指标上报，否则可靠性被悄悄降级。
	spoolLimits TelemetrySpoolLimits
	degraded    atomic.Bool
}

// PersistenceStats 返回 telemetry_spool 机制的观测快照（#42）：
// 容量/占用来自磁盘 spool，丢弃按层级来自本管道的 drop 计数
// （队列溢出且落盘失败、上传耗尽且落盘失败——这些是真正丢失的条目），
// 降级态在 SpoolDir 已配置但 spool 构造失败时置位。
func (r *PluginReporter) PersistenceStats() heartbeat.MechanismStats {
	st := heartbeat.MechanismStats{
		Mechanism:    heartbeat.MechanismTelemetrySpool,
		LimitBytes:   r.spoolLimits.MaxBytes,
		LimitEntries: int64(r.spoolLimits.MaxEntries),
		RetainSec:    int64(r.spoolLimits.RetainSec),
		Degraded:     r.degraded.Load(),
	}
	droppedByType := map[string]int64{
		string(tierEvents):    r.eventsDroppedOverflow.Load() + r.eventsDroppedUpload.Load(),
		string(tierArtifacts): r.artifactsDroppedOverflow.Load() + r.artifactsDroppedUpload.Load(),
	}
	if r.spool != nil {
		usedBytes, usedEntries, evicted, evictedByTier, watermark := r.spool.snapshot()
		st.UsedBytes = usedBytes
		st.UsedEntries = usedEntries
		st.Watermark = watermark
		st.EvictedTotal = evicted
		if len(evictedByTier) > 0 {
			st.EvictedByType = evictedByTier
		}
	} else {
		// 降级/未启用：占用以内存队列深度近似（条数），字节未知记 0。
		st.UsedEntries = int64(len(r.eventQ) + len(r.artifactQ))
		st.Watermark = heartbeat.WatermarkHit(st.UsedEntries, st.LimitEntries, r.spoolLimits.WatermarkPercent)
	}
	for _, n := range droppedByType {
		st.DroppedTotal += n
	}
	st.DroppedByType = droppedByType
	return st
}

// NewPluginReporter 构造分级插件数据上报器并启动各层上传 goroutine
// （启用 spool 时另启动补发循环）。
func NewPluginReporter(ctx context.Context, client *Client, agentID func() uint64, log logx.Logger,
	opts TelemetryOptions,
) *PluginReporter {
	deadline, attempts := opts.UploadDeadline, opts.UploadAttempts
	if deadline <= 0 {
		deadline = defaultUploadDeadline
	}
	if attempts <= 0 {
		attempts = defaultUploadAttempts
	}
	limits := opts.SpoolLimits
	if opts.SpoolMaxBytes > 0 && limits.MaxBytes <= 0 {
		limits.MaxBytes = opts.SpoolMaxBytes
	}
	if log == nil {
		log = logx.Nop()
	}
	r := &PluginReporter{
		client:         client,
		agentID:        agentID,
		log:            log,
		metricQ:        make(chan pendingReport, pluginQueueDepth),
		eventQ:         make(chan pendingReport, eventQueueDepth),
		artifactQ:      make(chan pendingReport, artifactQueueDepth),
		uploadDeadline: deadline,
		uploadAttempts: attempts,
		spoolLimits:    limits,
		replayRate:     opts.ReplayRatePerSec,
		replayInterval: telemetryReplayInterval,
	}
	if opts.SpoolDir != "" {
		spool, err := newTelemetrySpool(opts.SpoolDir, limits, log)
		if err != nil {
			// spool 不可用（磁盘/权限问题）：events/artifacts 退化为纯内存
			// 丢弃语义，不能阻断插件数据主链路。
			// degraded 必须显式上报（#42 验收）：置位并随心跳/指标带出。
			r.degraded.Store(true)
			log.Warn("telemetry spool unavailable; DEGRADED to in-memory only, events will be dropped on overflow",
				"dir", opts.SpoolDir, "degraded", true, logx.ErrKey, err)
		} else {
			r.spool = spool
		}
	}
	// #42：注册心跳 persistence_stats 统计源（同名覆盖，进程内单实例）。
	heartbeat.RegisterStats(heartbeat.MechanismTelemetrySpool, r.PersistenceStats)
	go r.uploadLoop(ctx, tierMetrics)
	go r.uploadLoop(ctx, tierEvents)
	go r.uploadLoop(ctx, tierArtifacts)
	if r.spool != nil {
		go r.replayLoop(ctx)
	}
	return r
}

// Report 实现 datachan/server.Reporter：按 DataType 分级入队，不做同步上传。
func (r *PluginReporter) Report(data []byte, taskID uint64) error {
	return r.ReportAsTier(data, taskID, "")
}

// ReportAsTier 按调用方给定的层级入队（#122）：bpf stream 批次在打包时
// 已知 data_type，带外传入层级省掉「自己压缩 → 又立刻解压解析一遍」的
// 重复开销。tier 传空时回落 classifyTelemetry。
func (r *PluginReporter) ReportAsTier(data []byte, taskID uint64, tier telemetryTier) error {
	if len(data) == 0 {
		return nil
	}
	id := r.agentID()
	if id == 0 {
		return nil
	}
	if tier == "" {
		tier = classifyTelemetry(data)
	}
	item := pendingReport{data: data, taskID: taskID, recipient: id}
	switch tier {
	case tierEvents:
		r.enqueue(r.eventQ, item, tierEvents)
	case tierArtifacts:
		r.enqueue(r.artifactQ, item, tierArtifacts)
	default:
		r.enqueue(r.metricQ, item, tierMetrics)
	}
	return nil
}

// enqueue 把载荷推入层级队列；队列满时的策略按层级区分：
//   - metrics：丢最旧保最新（可聚合），计入 dropped{metrics,queue_overflow}；
//   - events/artifacts：落盘 spool（时间戳随载荷保留）；落盘失败才丢弃。
func (r *PluginReporter) enqueue(q chan pendingReport, item pendingReport, tier telemetryTier) {
	if tier == tierMetrics {
		r.enqueueDropOldest(q, item, tier)
		return
	}
	select {
	case q <- item:
		return
	default:
	}
	// 队列满：落盘补发。
	if r.spoolPush(tier, item.data, item.taskID, true) {
		return
	}
	r.countDrop(tier, true)
	r.warnDropThrottled(tier, "queue overflow and spool write failed", item.taskID)
}

// enqueueDropOldest 是 metrics 的丢最旧入队（历史语义 + 计数）。
func (r *PluginReporter) enqueueDropOldest(q chan pendingReport, item pendingReport, tier telemetryTier) {
	select {
	case q <- item:
		return
	default:
	}
	// 队列满：丢最旧、保最新。
	select {
	case <-q:
		r.countDrop(tier, true)
	default:
	}
	select {
	case q <- item:
	default:
		r.countDrop(tier, true)
	}
	r.warnDropThrottled(tier, "queue overflow, dropping oldest", item.taskID)
}

// uploadLoop 依次上传指定层级的队列；每条消息有独立的时间预算。
// events/artifacts 重试耗尽后落盘 spool（不丢），metrics 丢弃并计数。
func (r *PluginReporter) uploadLoop(ctx context.Context, tier telemetryTier) {
	var q chan pendingReport
	switch tier {
	case tierEvents:
		q = r.eventQ
	case tierArtifacts:
		q = r.artifactQ
	default:
		q = r.metricQ
	}
	for {
		select {
		case <-ctx.Done():
			return
		case item := <-q:
			if r.uploadOne(ctx, tier, item) {
				continue
			}
			// 上传失败：events/artifacts 落盘补发；metrics 丢弃。
			if tier == tierMetrics {
				r.metricsDroppedUpload.Add(1)
				r.warnDropThrottled(tier, "dropped after upload retries", item.taskID)
				continue
			}
			if !r.spoolPush(tier, item.data, item.taskID, false) {
				r.countDrop(tier, false)
				r.warnDropThrottled(tier, "dropped after upload retries and spool write failed", item.taskID)
			}
		}
	}
}

// uploadOne 带预算与重试地上传一条数据；返回是否成功。
func (r *PluginReporter) uploadOne(ctx context.Context, tier telemetryTier, item pendingReport) bool {
	deadline := time.Now().Add(r.uploadDeadline)
	var err error
	started := time.Now()
	// Each queued measurement is a separate delivery even when its bytes
	// are identical to the last one. Only immediate retries share this ID.
	var upload string
	if tier == tierMetrics {
		var id [16]byte
		if _, err := crand.Read(id[:]); err != nil {
			return false
		}
		upload = hex.EncodeToString(id[:])
	}
	for attempt := 0; attempt < r.uploadAttempts; attempt++ {
		id := r.agentID()
		if id == 0 || (upload != "" && id != item.recipient) {
			return false
		}
		callCtx, cancel := context.WithDeadline(ctx, deadline)
		err = r.client.uploadPluginData(callCtx, id, item.data, upload)
		cancel()
		if err == nil {
			elapsed := time.Since(started)
			r.uploadLatencyCount.Add(1)
			r.uploadLatencyNanos.Add(int64(elapsed))
			metrics.ObserveTelemetryUpload(string(tier), elapsed)
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		r.countUploadFailure(tier)
		if r.log != nil {
			r.log.Warn("upload plugin data failed",
				"task_id", item.taskID,
				"tier", string(tier),
				"attempt", attempt+1, logx.ErrKey, err)
		}
		// The service has associated this ID with another body or project.
		// Do not change the ID and turn a conflict into a new delivery.
		if errors.Is(err, errPluginUploadConflict) || attempt+1 >= r.uploadAttempts {
			break
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		delay := time.Duration(attempt+1) * time.Second
		if delay > remaining {
			delay = remaining
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay):
		}
	}
	return false
}

// replayLoop 周期性补发 spool 积压：events 优先于 artifacts，层内按
// 落盘顺序（FIFO，原始时间戳不丢失）。控制面恢复后积压被消化。
//
// 限速（#43）：replayRate>0 时用令牌桶约束每秒补发条数——长断线恢复
// 后不再瞬间打爆控制面；rate<=0 保持历史行为（当轮全部补完）。
func (r *PluginReporter) replayLoop(ctx context.Context) {
	interval := r.replayInterval
	if interval <= 0 {
		interval = telemetryReplayInterval
	}
	// 首个重放 tick 随机延迟 [0, interval)（#119）：令牌桶初始是满的，
	// 机群同时恢复/重启时每台节点头一个 tick 都会发满额（如 20 条）POST，
	// 随机延迟错开相位，避免机群级同步突发。
	first := time.NewTimer(time.Duration(rand.Int63n(int64(interval)) + 1))
	select {
	case <-ctx.Done():
		first.Stop()
		return
	case <-first.C:
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var bucket *ratelimit.TokenBucket
	if r.replayRate > 0 {
		// 容量 = rate（突发上限 1 秒的量），每秒补充 rate 个令牌。
		bucket = ratelimit.NewTokenBucketFloat(float64(r.replayRate), r.replayRate)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if r.agentID() == 0 {
				continue
			}
			// 控制面恢复后消化积压：events 优先于 artifacts，某层失败
			// 即停该层、下层继续，全部失败则下个周期重试；限速时令牌
			// 耗尽即结束本轮（下个 ticker 周期继续，不阻塞退出响应）。
		tiers:
			for _, tier := range []telemetryTier{tierEvents, tierArtifacts} {
				for {
					if bucket != nil && !bucket.Allow() {
						break tiers // 本周期额度用完
					}
					if !r.replayOne(tier) {
						break // 该层无可补发/失败，换下一层
					}
					if ctx.Err() != nil {
						return
					}
				}
			}
		}
	}
}

// replayOne 补发一条最旧的积压载荷；成功（含删除 spool 文件）返回 true，
// 失败保留在盘上返回 false，下个周期重试。没有积压时返回 false。
func (r *PluginReporter) replayOne(tier telemetryTier) bool {
	path, data, err := r.spool.pop(tier)
	if err != nil {
		r.log.Warn("read telemetry spool failed", "tier", string(tier), logx.ErrKey, err)
		return false
	}
	if path == "" {
		return false
	}
	id := r.agentID()
	if id == 0 {
		return false
	}
	callCtx, cancel := context.WithTimeout(context.Background(), r.uploadDeadline)
	err = r.client.UploadPluginData(callCtx, id, data)
	cancel()
	if err != nil {
		r.countReplayFailure(tier)
		return false
	}
	if err := r.spool.remove(path); err != nil {
		r.log.Warn("remove replayed spool file failed", "path", path, logx.ErrKey, err)
		return false
	}
	r.countReplay(tier)
	return true
}

// SpoolLocalPlan 把离线本地计划的结果载荷直接落盘 events 层 spool
// （#43）：计划只在离线窗口执行，上传必然失败，因此绕过内存队列直落
// 磁盘，恢复后随既有限速补发链路上报。载荷需已是 zlib+PluginData 形态
// （由接线方构造，与 classify/decode 口径一致）。spool 不可用（未配置
// 或降级）时返回 error，调用方把该次计划执行计为 error。
func (r *PluginReporter) SpoolLocalPlan(payload []byte, taskID uint64) error {
	if r.spool == nil {
		return errors.New("telemetry spool unavailable (not configured or degraded)")
	}
	// 不并入既有 spooled{reason=queue_overflow/upload_failed} 计数——
	// 那两个 reason 语义明确；本地计划落盘由 edge_local_plan_runs_total
	// 与 spool backlog 指标观测，避免污染既有口径。
	return r.spool.push(tierEvents, payload, taskID)
}

// spoolPush 落盘一条载荷并计数；失败返回 false（调用方按丢弃处理）。
// overflow 标记区分溢出落盘与上传失败落盘两种原因（便于归因）。
func (r *PluginReporter) spoolPush(tier telemetryTier, data []byte, taskID uint64, overflow bool) bool {
	if r.spool == nil {
		return false
	}
	if err := r.spool.push(tier, data, taskID); err != nil {
		if r.log != nil {
			r.log.Warn("telemetry spool write failed", "tier", string(tier), logx.ErrKey, err)
		}
		return false
	}
	if tier == tierEvents {
		if overflow {
			r.eventsSpooledOverflow.Add(1)
		} else {
			r.eventsSpooledUploadFail.Add(1)
		}
	} else {
		if overflow {
			r.artifactsSpooledOverflow.Add(1)
		} else {
			r.artifactsSpooledUploadFail.Add(1)
		}
	}
	return true
}

// countDrop 累计丢弃计数（overflow=true 为队列溢出，false 为上传链路失败）。
func (r *PluginReporter) countDrop(tier telemetryTier, overflow bool) {
	switch tier {
	case tierEvents:
		if overflow {
			r.eventsDroppedOverflow.Add(1)
		} else {
			r.eventsDroppedUpload.Add(1)
		}
	case tierArtifacts:
		if overflow {
			r.artifactsDroppedOverflow.Add(1)
		} else {
			r.artifactsDroppedUpload.Add(1)
		}
	default:
		if overflow {
			r.metricsDroppedOverflow.Add(1)
		} else {
			r.metricsDroppedUpload.Add(1)
		}
	}
}

// countUploadFailure / countReplay / countReplayFailure 是细粒度自监控计数。
func (r *PluginReporter) countUploadFailure(tier telemetryTier) {
	switch tier {
	case tierEvents:
		r.eventsUploadFailures.Add(1)
	case tierArtifacts:
		r.artifactsUploadFailures.Add(1)
	default:
		r.metricsUploadFailures.Add(1)
	}
}

func (r *PluginReporter) countReplay(tier telemetryTier) {
	if tier == tierEvents {
		r.eventsReplayed.Add(1)
	} else {
		r.artifactsReplayed.Add(1)
	}
}

func (r *PluginReporter) countReplayFailure(tier telemetryTier) {
	if tier == tierEvents {
		r.eventsReplayFailed.Add(1)
	} else {
		r.artifactsReplayFailed.Add(1)
	}
}

// warnDropThrottled 对丢弃/异常做节流告警（每 100 条一条），避免日志风暴。
func (r *PluginReporter) warnDropThrottled(tier telemetryTier, msg string, taskID uint64) {
	if r.log == nil {
		return
	}
	total := r.droppedFor(tier)
	if total%100 != 1 {
		return
	}
	r.log.Warn("plugin telemetry dropped", "tier", string(tier), msg, "dropped_total", total, "task_id", taskID)
}

// TelemetryStats 是遥测管道的自监控快照。
type TelemetryStats struct {
	// Dropped 是 dropped_total{data_type, reason}：层级 → 原因 → 计数。
	Dropped map[string]map[string]int64
	// Spooled 是队列溢出/上传失败落盘的条数（层级 → 计数）。
	Spooled map[string]map[string]int64
	// Replayed / ReplayFailed 是 spool 补发成功/失败条数（层级 → 计数）。
	Replayed     map[string]int64
	ReplayFailed map[string]int64
	// UploadFailures 是各层级上传失败尝试次数。
	UploadFailures map[string]int64
	// SpoolItems / SpoolBytes 是磁盘 spool 的积压深度与字节数。
	SpoolItems int64
	SpoolBytes int64
	// AvgUploadMillis 是平均单条上传时延（含重试总时长）。
	AvgUploadMillis float64
}

// Stats 汇总当前自监控指标（供状态接口/诊断查询）。
func (r *PluginReporter) Stats() TelemetryStats {
	stats := TelemetryStats{
		Dropped:        map[string]map[string]int64{},
		Spooled:        map[string]map[string]int64{},
		Replayed:       map[string]int64{},
		ReplayFailed:   map[string]int64{},
		UploadFailures: map[string]int64{},
	}
	drop := func(tier string, m map[string]int64) { stats.Dropped[tier] = m }
	drop(string(tierMetrics), map[string]int64{
		"queue_overflow": r.metricsDroppedOverflow.Load(),
		"upload_failed":  r.metricsDroppedUpload.Load(),
	})
	drop(string(tierEvents), map[string]int64{
		"spool_write_failed": r.eventsDroppedOverflow.Load() + r.eventsDroppedUpload.Load(),
	})
	drop(string(tierArtifacts), map[string]int64{
		"spool_write_failed": r.artifactsDroppedOverflow.Load() + r.artifactsDroppedUpload.Load(),
	})
	sp := func(tier string, overflow, uploadFail int64) {
		stats.Spooled[tier] = map[string]int64{
			"queue_overflow": overflow,
			"upload_failed":  uploadFail,
		}
	}
	sp(string(tierEvents), r.eventsSpooledOverflow.Load(), r.eventsSpooledUploadFail.Load())
	sp(string(tierArtifacts), r.artifactsSpooledOverflow.Load(), r.artifactsSpooledUploadFail.Load())
	stats.Replayed[string(tierEvents)] = r.eventsReplayed.Load()
	stats.Replayed[string(tierArtifacts)] = r.artifactsReplayed.Load()
	stats.ReplayFailed[string(tierEvents)] = r.eventsReplayFailed.Load()
	stats.ReplayFailed[string(tierArtifacts)] = r.artifactsReplayFailed.Load()
	stats.UploadFailures[string(tierMetrics)] = r.metricsUploadFailures.Load()
	stats.UploadFailures[string(tierEvents)] = r.eventsUploadFailures.Load()
	stats.UploadFailures[string(tierArtifacts)] = r.artifactsUploadFailures.Load()
	if r.spool != nil {
		stats.SpoolItems, stats.SpoolBytes = r.spool.backlog()
	}
	if n := r.uploadLatencyCount.Load(); n > 0 {
		stats.AvgUploadMillis = float64(r.uploadLatencyNanos.Load()) / float64(n) / float64(time.Millisecond)
	}
	return stats
}

// QueueDepths 返回三条层级队列的当前深度（拉取式指标用；len 对 channel
// 天然并发安全）。
func (r *PluginReporter) QueueDepths() map[string]int {
	return map[string]int{
		string(tierMetrics):   len(r.metricQ),
		string(tierEvents):    len(r.eventQ),
		string(tierArtifacts): len(r.artifactQ),
	}
}

// droppedFor 返回指定层级的丢弃总数（节流告警用）。
func (r *PluginReporter) droppedFor(tier telemetryTier) int64 {
	switch tier {
	case tierEvents:
		return r.eventsDroppedOverflow.Load() + r.eventsDroppedUpload.Load()
	case tierArtifacts:
		return r.artifactsDroppedOverflow.Load() + r.artifactsDroppedUpload.Load()
	default:
		return r.metricsDroppedOverflow.Load() + r.metricsDroppedUpload.Load()
	}
}
