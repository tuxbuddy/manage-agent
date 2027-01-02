package httpreport

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/oekit/concurrency/retry"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	dc "github.com/tuxbuddy/manage-agent/internal/datachan/server"
	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
	"github.com/tuxbuddy/manage-agent/internal/metrics"
	"github.com/tuxbuddy/manage-agent/internal/outbox"
	"github.com/tuxbuddy/manage-agent/internal/upgrade"
	"github.com/tuxbuddy/manage-plugins/policy"
)

// exitProcess 便于测试替换。
var exitProcess = func(code int) { os.Exit(code) }

func runOpsLoop(ctx context.Context, client *Client, agentID func() uint64,
	cfg config.ControlPlaneConfig, dataDir string, log logx.Logger, plugins PluginController,
	pol *policy.Engine, ob *outbox.Store, refresh chan<- struct{},
) {
	// 升级对账（issue #4）：进程启动后先结清上次升级留下的 pending
	// 记录（确认新版本存活 / 恢复回滚点），再开始领任务。
	if res, err := upgrade.ReconcilePending(upgrade.ReconcileConfig{
		StateDir: filepath.Join(dataDir, "upgrade"),
		Log:      log,
	}); err != nil {
		log.Warn("upgrade pending reconcile failed", logx.ErrKey, err)
	} else if res.Pending != nil {
		log.Info("upgrade pending reconciled",
			"reason", res.Reason,
			"rolled_back", res.RolledBack,
			"confirmed", res.Confirmed,
			"to_version", res.Pending.ToVersion)
	}
	interval := time.Duration(cfg.OpsPollIntervalSec) * time.Second
	if interval < 3*time.Second {
		interval = 10 * time.Second
	}
	ticker := time.NewTicker(jitterInterval(interval))
	defer ticker.Stop()
	poll := func() {
		id := agentID()
		if id == 0 {
			return
		}
		tasks, err := client.opsTasks(ctx, id, 5, workflowCapabilities(cfg))
		if err != nil {
			if ctx.Err() == nil {
				log.Warn("pull ops tasks failed", logx.ErrKey, err)
			}
			return
		}
		for _, task := range tasks {
			// Outbox 去重（issue #3）：该目标已有未投递结果时不再重复执行
			// （防重复变更），只把存量结果提前到本轮补发。
			if ob != nil {
				taskKey := strconv.FormatUint(task.TargetID, 10)
				if existing, found, findErr := ob.FindPending(outbox.KindOps, taskKey); findErr == nil && found {
					log.Warn("ops task already has unreported result; skipping re-execution",
						"target_id", task.TargetID, "outbox_id", existing.ID)
					_ = ob.RequeueNow(existing.ID)
					continue
				}
			}
			opsStarted := time.Now()
			report, restart := executeOpsTask(ctx, cfg, dataDir, task, client, id, log, plugins, pol)
			metrics.ObserveOps(report.Status, time.Since(opsStarted))
			deliverOpsReport(ctx, ob, client, id, task.TargetID, report, log)
			if cfg.EnableInventory && task.Action == "patch_apply" && report.Status != OpsStatusDenied {
				select {
				case refresh <- struct{}{}:
				default:
				}
			}
			if restart {
				log.Info("restarting agent after ops task", "target_id", task.TargetID)
				time.Sleep(500 * time.Millisecond)
				exitProcess(0)
				return
			}
		}
	}
	poll()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			poll()
		}
	}
}

func reportWithRetry(ctx context.Context, client *Client, agentID, targetID uint64,
	report OpsReport,
) error {
	return retry.Do(ctx, retry.Config{
		Attempts: 3,
		Delay:    time.Second,
		Linear:   true,
	}, func(int) error {
		return client.ReportOps(ctx, agentID, targetID, report)
	})
}

// deliverOpsReport 把一条运维结果投递给控制面（issue #3）。
// 有 Outbox 时先落盘再投递（attempt/fencing 随载荷带给控制面做幂等去重），
// 失败由 Dispatcher 补发；无 Outbox 时保持旧的 3 次重试直传。
func deliverOpsReport(ctx context.Context, ob *outbox.Store, client *Client,
	agentID, targetID uint64, report OpsReport, log logx.Logger,
) {
	if ob == nil {
		if err := reportWithRetry(ctx, client, agentID, targetID, report); err != nil && ctx.Err() == nil {
			log.Warn("report ops result failed", "target_id", targetID, logx.ErrKey, err)
		}
		return
	}
	payload, err := json.Marshal(report)
	if err != nil {
		log.Warn("marshal ops report failed; sending without outbox",
			"target_id", targetID, logx.ErrKey, err)
		_ = reportWithRetry(ctx, client, agentID, targetID, report)
		return
	}
	err = outbox.SendWithOutbox(ctx, ob, outbox.KindOps,
		strconv.FormatUint(targetID, 10), targetID, agentID, "", payload,
		func(sendCtx context.Context, e outbox.Entry) error {
			rpt := report
			rpt.Attempt = e.Attempt
			rpt.FencingToken = e.FencingToken
			return reportWithRetry(sendCtx, client, agentID, e.RefID, rpt)
		}, log)
	if err != nil && !errors.Is(err, outbox.ErrDuplicate) && ctx.Err() == nil {
		log.Warn("ops result left pending in outbox; dispatcher will re-deliver",
			"target_id", targetID, logx.ErrKey, err)
	}
}

// maxPendingSamples 限制失败重传的样本积压，控制面长时间不可用时保留整批结果未知的请求，优先丢弃最旧的待发样本。
const maxPendingSamples = 10000

func runMetricsLoop(ctx context.Context, client *Client, agentID func() uint64,
	cfg config.ControlPlaneConfig, log logx.Logger, dataDir, machineID string, persistence config.PersistenceConfig,
) {
	interval := time.Duration(cfg.MetricsIntervalSec) * time.Second
	if interval < 10*time.Second {
		interval = 60 * time.Second
	}
	collector := &metricsCollector{hostRoot: ValidMetricsHostRoot(cfg.MetricsHostRoot, log)}
	interval = jitterInterval(interval)
	queue, err := newHostMetrics(dataDir, client.baseURL, machineID, persistence)
	if err != nil {
		log.Warn("host metric queue unavailable, using memory until restart", logx.ErrKey, err)
	}
	defer queue.close()
	if err := queue.restore(agentID()); err != nil {
		log.Warn("cannot inspect persisted host metrics", logx.ErrKey, err)
	}
	high := false
	heartbeat.RegisterStats(heartbeat.MechanismHostMetrics, queue.snapshot)
	defer heartbeat.UnregisterStats(heartbeat.MechanismHostMetrics)
	upload := func() {
		id := agentID()
		if id == 0 {
			return
		}
		samples := collector.Collect()
		// agent 自身健康样本复用同一上报链路：控制台「整机监控」页无需
		// 新增接口即可看到 agent 进程资源与管道自监控（agent_* 系列）。
		if self := metrics.SelfSamples(); len(self) > 0 {
			ts := time.Now().Unix()
			tags := sourceTags()
			for _, s := range self {
				samples = append(samples, MetricSample{Metric: s.Name, Value: s.Value, TS: ts, Tags: tags})
			}
		}
		dropped, err := queue.cycle(ctx, id, samples, agentID, client.UploadMetrics, time.Now().Add(interval))
		st := queue.snapshot()
		if !high && st.Watermark {
			log.Warn("host metric queue reached high watermark", "samples", st.UsedEntries, "bytes", st.UsedBytes)
		}
		high = st.Watermark
		if dropped > 0 && ctx.Err() == nil {
			log.Warn("pending metric samples discarded", "count", dropped)
		}
		if err != nil && ctx.Err() == nil {
			log.Warn("upload metrics failed; will retry next tick", logx.ErrKey, err)
		}
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		upload()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// pushProcessTopK 把一轮快照逐个推给控制面（契约一次一个 metric）。
//
// 逐个上报：一个指标失败不拖累另一个，计数按快照粒度如实反映；失败不缓存
// 重传（Top-K 是「当前占资源的快照」，过期即无价值）。抽成独立函数是为了
// 让上报面可用 httptest 直接断言（见 process_topk_loop_test.go）。
func pushProcessTopK(ctx context.Context, client *Client, id uint64,
	snapshots []TopKSnapshot, log logx.Logger,
) {
	for _, snap := range snapshots {
		if err := client.UploadTopK(ctx, id, snap); err != nil {
			if ctx.Err() == nil {
				log.Warn("upload process top-k failed",
					logx.ErrKey, err, "metric", snap.Metric)
			}
			metrics.ProcessTopKPushTotal.WithLabelValues("error").Inc()
			continue
		}
		metrics.ProcessTopKPushTotal.WithLabelValues("success").Inc()
	}
}

// runProcessTopKLoop 周期采集进程级 Top-K 快照并按控制面契约上报
// （Epic#12 §1「进程级 Top-K」，manage-service#54：POST /agents/:id/topk，
// metric 带保留前缀 topk.）。
//
// 独立周期（不与主机指标面同频）：进程级序列是控制面存储容量的主要增量之一
// （1000 节点 × 2 指标 × Top-10 × 60s ⇒ 约 +2.9% 样本/日），一个较慢的周期
// 已足够回答「谁在占资源」，不必跟主机指标同频倾泻。
//
// 上传失败不缓存重传：Top-K 是「当前占资源的快照」，过期后没有价值（下一轮
// 就是新快照），缓存只会把过期快照写进控制面。
func runProcessTopKLoop(ctx context.Context, client *Client, agentID func() uint64,
	cfg config.ControlPlaneConfig, log logx.Logger,
) {
	interval := time.Duration(cfg.ProcessTopKIntervalSec) * time.Second
	if interval < 30*time.Second {
		interval = 60 * time.Second
	}
	collector := newProcessTopKCollector(cfg)
	upload := func() {
		id := agentID()
		if id == 0 {
			return
		}
		snapshots := collector.Collect(time.Now())
		if len(snapshots) == 0 {
			return
		}
		pushProcessTopK(ctx, client, id, snapshots, log)
	}
	upload()
	ticker := time.NewTicker(jitterInterval(interval))
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			upload()
		}
	}
}

// uploadInventory 把一轮采集到的清单上传到控制面（最多 3 次尝试）。
// 每轮重试都重新读取当前 agent id：401 自愈重注册是并发的，捕获旧 id
// 会让后续重试继续打旧路径并全部 401（#108）。返回是否最终成功。
func uploadInventory(ctx context.Context, client *Client, agentID func() uint64,
	inventory Inventory, started time.Time, log logx.Logger,
) bool {
	// 清单上报此前无任何重试，单次网络抖动就丢掉整轮采集（重跑 rpm -qa 成本高）。
	err := retry.Do(ctx, retry.Config{
		Attempts: 3,
		Delay:    time.Second,
		Linear:   true,
	}, func(attempt int) error {
		id := agentID()
		if id == 0 {
			return errors.New("agent identity not ready")
		}
		err := client.UploadInventory(ctx, id, inventory)
		if err == nil {
			metrics.InventoryUploadsTotal.WithLabelValues("success").Inc()
			metrics.InventoryLastSuccess.SetToCurrentTime()
			metrics.InventoryDuration.Observe(time.Since(started).Seconds())
			if ctx.Err() == nil {
				log.Info("inventory uploaded", "packages", len(inventory.Packages))
			}
			return nil
		}
		metrics.InventoryUploadsTotal.WithLabelValues("error").Inc()
		if ctx.Err() == nil {
			log.Warn("upload inventory failed",
				"attempt", attempt, logx.ErrKey, err)
		}
		return err
	})
	if err == nil || ctx.Err() != nil {
		return err == nil
	}
	metrics.InventoryDuration.Observe(time.Since(started).Seconds())
	log.Warn("inventory upload failed after retries; will retry soon", logx.ErrKey, err)
	return false
}

// inventoryUploadRetryInit 是上传失败后的首个重试等待（#108：冷启动/自愈
// 重注册窗口内注册可能还没完成，短退避而不是等下一个 6h 常规周期）。
const inventoryUploadRetryInit = 30 * time.Second

// inventoryUploadRetryMax 是上传重试的指数退避上限（#118）。
const inventoryUploadRetryMax = 10 * time.Minute

// sleepAfter 等待 d（≤0 立即返回）；ctx 取消返回 false。
func sleepAfter(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// runInventoryLoop 周期采集并上传清单。
func runInventoryLoop(ctx context.Context, client *Client, agentID func() uint64,
	cfg config.ControlPlaneConfig, dataDir string, log logx.Logger, plugins PluginController,
	pluginServer *dc.Server, refresh <-chan struct{},
) {
	interval := time.Duration(cfg.InventoryIntervalSec) * time.Second
	if interval < 5*time.Minute {
		interval = 6 * time.Hour
	}
	go runInventoryCollectorLoop(ctx, client, agentID, interval, inventoryUploadRetryInit, log,
		func() Inventory {
			inventory := CollectInventory(dataDir, plugins)
			inventory.WorkflowCapabilities = workflowCapabilities(cfg)
			// 合并数据通道的实连握手登记（issue #6）：negotiated_sdk_version 让
			// 控制面看到「manifest 声明版本 vs 实连协商版本」的对账结果。
			mergeSDKRegistrations(inventory.Plugins, pluginServer)
			return inventory
		}, refresh)
}

// runInventoryCollectorLoop 采集与上传解耦的清单循环（#118）：上传失败只
// 重试上传（采集结果留在内存，指数退避 + 抖动，上限 10 分钟），不再每
// 30 秒整轮重采集（rpm -qa ×2 的空转）；上传成功或常规采集间隔到期后才
// 重新采集。agentID()==0 时按短退避等待身份就绪（#108 口径）。
func runInventoryCollectorLoop(ctx context.Context, client *Client, agentID func() uint64,
	interval, retryInit time.Duration, log logx.Logger, collect func() Inventory, triggers ...<-chan struct{},
) {
	var refresh <-chan struct{}
	if len(triggers) > 0 {
		refresh = triggers[0]
	}

	if interval <= 0 {
		interval = 6 * time.Hour
	}
	if retryInit <= 0 {
		retryInit = inventoryUploadRetryInit
	}
	backoff := retryInit
	var pending *Inventory    // 已采集待上传的清单；nil = 需要重新采集
	var collectedAt time.Time // 本轮采集开始时间（时长指标口径：采集→上传）
	var nextCollect time.Time
	wait := func(delay time.Duration) bool {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		case <-refresh:
			pending = nil
			backoff = retryInit
			return true
		}
	}
	for {
		if ctx.Err() != nil {
			return
		}
		if agentID() == 0 {
			// 身份未就绪（冷启动/重注册窗口）：短退避等待，不采集。
			if !sleepAfter(ctx, jitterInterval(retryInit)) {
				return
			}
			continue
		}
		if pending == nil || time.Now().After(nextCollect) {
			collectedAt = time.Now()
			inventory := collect()
			pending = &inventory
			nextCollect = collectedAt.Add(jitterInterval(interval))
		}
		if uploadInventory(ctx, client, agentID, *pending, collectedAt, log) {
			pending = nil
			backoff = retryInit
			// 上传成功：睡到常规采集到期点，下一轮落回常规周期。
			if !wait(time.Until(nextCollect)) {
				return
			}
			continue
		}
		// 仅重试上传：退避按指数拉长（+抖动），封顶 10 分钟。
		if !wait(jitterInterval(backoff)) {
			return
		}
		backoff *= 2
		if backoff > inventoryUploadRetryMax {
			backoff = inventoryUploadRetryMax
		}
	}
}
