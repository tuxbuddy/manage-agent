package main

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kmsg-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/kmsg-monitor/logger"
	"github.com/tuxbuddy/manage-agent/plugins/kmsg-monitor/rules"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/kmsg"
)

const (
	PluginName    = "kmsg_monitor"
	PluginVersion = "v1.0.0"

	// kmsgDevPath 是内核日志设备（共享读取器按裸 syscall 打开）。
	kmsgDevPath = "/dev/kmsg"

	// maxBufferedMetrics 限制待推送缓冲：agent 长时间不可达时丢最旧，
	// 防止内存无界增长（与 kernel-monitor / os-monitor 同纪律）。
	maxBufferedMetrics = 20000
)

// logRuleError 把坏规则的结构化错误记日志（不打断其余规则）。
func logRuleError(err error) {
	logger.Error("kmsg rule compile error: %v", err)
}

// Worker 主工作器（kernel-monitor 同构）：enabled=false 时不起任何扫描
// 循环、不打开 /dev/kmsg，进程保持心跳静默直至信号退出。
type Worker struct {
	cfg    *config.AppConfig
	engine *rules.Engine
	dedup  *rules.Dedup

	// scan 是 /dev/kmsg 扫描注入点（默认 kmsg.Scan + 配置上限；单测注入
	// 夹具记录）。
	scan func(cutoffUS int64, opts kmsg.Options, fn func(kmsg.Record)) kmsg.Result
	// uptime 注入点（默认 kmsg.UptimeSeconds；单测覆盖）。
	uptime func() (float64, error)
	// now 时钟注入点（冷却判定与 observed_at 折算；单测覆盖）。
	now func() time.Time

	running bool
	stopCh  chan struct{}

	collecting atomic.Bool
	pushing    atomic.Bool

	mu      sync.Mutex
	metrics []*agent.Metric

	// 累计计数（自进程启动；进 counter 指标）。
	totalHits    map[string]int64
	totalEmitted map[string]int64

	// unsupported 连续不可读轮数与挂起态：结构化 unsupported 后不空转
	//（超过 MaxUnsupportedRounds 轮即挂起扫描，重启进程才会重试）。
	unsupportedRounds int
	suspended         bool
}

// NewWorker 创建工作器：enabled=true 时编译规则集（配置 overrides 非空即
// 整体替换内置默认集）并初始化冷却去重。
func NewWorker(cfg *config.AppConfig) *Worker {
	specs := rules.BuiltinSpecs()
	if len(cfg.KmsgRules.Rules) > 0 {
		specs = make([]rules.Spec, 0, len(cfg.KmsgRules.Rules))
		for _, r := range cfg.KmsgRules.Rules {
			specs = append(specs, rules.Spec{Name: r.Name, Pattern: r.Pattern, Severity: r.Severity})
		}
	}
	return &Worker{
		cfg:          cfg,
		engine:       compileRules(specs),
		dedup:        rules.NewDedup(time.Duration(cfg.KmsgRules.Cooldown) * time.Second),
		scan:         defaultScan(cfg),
		uptime:       kmsg.UptimeSeconds,
		now:          time.Now,
		stopCh:       make(chan struct{}),
		totalHits:    map[string]int64{},
		totalEmitted: map[string]int64{},
	}
}

// defaultScan 用共享 kmsg 读取器构造生产扫描面（O_NONBLOCK 裸 syscall、
// 记录/字节双上限、cutoff 过滤——纪律与坑位说明见 sdk/kmsg 包注释）。
func defaultScan(cfg *config.AppConfig) func(int64, kmsg.Options, func(kmsg.Record)) kmsg.Result {
	return func(cutoffUS int64, opts kmsg.Options, fn func(kmsg.Record)) kmsg.Result {
		return kmsg.Scan(kmsgDevPath, cutoffUS, opts, fn)
	}
}

// Start 启动工作器（阻塞至 Stop）。enabled=false：不建 ticker、不打开
// /dev/kmsg、零序列——仅等待信号（agent 侧插件生命周期保持稳定）。
func (w *Worker) Start() {
	if w.running {
		return
	}
	w.running = true

	if !w.cfg.KmsgRules.Enabled {
		logger.Info("kmsg_rules disabled: /dev/kmsg stays closed, scanning loop not started")
		w.running = false
		return
	}

	scanTicker := time.NewTicker(time.Duration(w.cfg.KmsgRules.Interval) * time.Second)
	pushTicker := time.NewTicker(time.Duration(w.cfg.App.PushInterval) * time.Second)
	defer scanTicker.Stop()
	defer pushTicker.Stop()

	logger.Info("Worker started successfully")
	for w.running {
		select {
		case <-scanTicker.C:
			// 上一轮扫描未结束时跳过本轮，避免慢扫描时 goroutine 堆积。
			if w.collecting.CompareAndSwap(false, true) {
				go func() {
					defer w.collecting.Store(false)
					w.scanData()
				}()
			}
		case <-pushTicker.C:
			if w.pushing.CompareAndSwap(false, true) {
				go func() {
					defer w.pushing.Store(false)
					// 锁内取快照并重置，网络 IO 期间不持锁。
					w.mu.Lock()
					toPush := w.metrics
					w.metrics = nil
					w.mu.Unlock()

					if err := w.pushMetrics(toPush); err != nil {
						logger.Error("Failed to push metrics, metric size: %d, error: %v", len(toPush), err)
					} else if len(toPush) > 0 {
						logger.Info("Pushed %d metrics successfully", len(toPush))
					}
				}()
			}
		}
	}
}

// Stop 停止工作器。
func (w *Worker) Stop() {
	if !w.running {
		return
	}
	w.running = false
	close(w.stopCh)
	logger.Info("Worker stopped")
}

// scanData 执行一轮扫描并把聚合指标入缓冲（超上限丢最旧）。挂起态零工作
// （unsupported 不空转）。
func (w *Worker) scanData() {
	if !w.running || w.suspended {
		return
	}
	ts := time.Now()
	agg := w.scanRound(w.now())
	metrics := buildRoundMetrics(agg, w.totalHits, w.emittedTotals(), w.dedupSuppress(), uint64(ts.UnixNano()))

	w.mu.Lock()
	w.metrics = append(w.metrics, metrics...)
	if len(w.metrics) > maxBufferedMetrics {
		dropped := len(w.metrics) - maxBufferedMetrics
		w.metrics = w.metrics[dropped:]
		logger.Warn("Metric buffer overflow, dropped %d oldest metrics", dropped)
	}
	w.mu.Unlock()
	logger.Debug("Scanned %d records (%d bytes) at %s", agg.records, agg.bytes, ts.Format("2006-01-02 15:04:05"))
}

// scanRound 是一轮完整扫描（cutoff 窗口 → 逐记录排除边界 + 规则匹配 →
// 冷却去重 → 单轮上限 → 事件本地记录），返回聚合结论。
//
// /dev/kmsg 不可读：连续 MaxUnsupportedRounds 轮内每轮产出结构化
// unsupported 指标；超过即挂起扫描（不空转），重启进程才重试。
func (w *Worker) scanRound(now time.Time) roundAgg {
	agg := newRoundAgg()
	if !w.cfg.KmsgRules.Enabled {
		return agg
	}

	// cutoff 窗口：与 /proc/uptime 同源时钟（kmsg 头部时间戳）；不可读则
	// 退化为全缓冲计数（上限兜底；不可读本身显式记日志）。
	up, upErr := w.uptime()
	uptimeOK := upErr == nil
	var cutoff int64
	if uptimeOK {
		if c := (up - float64(w.cfg.KmsgRules.Lookback)) * 1e6; c > 0 {
			cutoff = int64(c)
		}
	} else {
		logger.Warn("/proc/uptime unreadable, kmsg window falls back to full buffer")
	}

	res := w.scan(cutoff, kmsg.Options{
		MaxRecords: w.cfg.KmsgRules.MaxRecords,
		MaxBytes:   w.cfg.KmsgRules.MaxBytes,
	}, func(r kmsg.Record) {
		w.onRecord(r, now, uptimeOK, up, &agg)
	})
	agg.records = res.Records
	agg.bytes = res.Bytes
	agg.truncated = res.Truncated

	if !res.Opened {
		agg.unsupport = true
		agg.reason = res.Reason
		w.unsupportedRounds++
		logger.Error("/dev/kmsg unsupported (round %d/%d): %s",
			w.unsupportedRounds, config.MaxUnsupportedRounds, res.Reason)
		if w.unsupportedRounds >= config.MaxUnsupportedRounds {
			w.suspended = true
			logger.Error("kmsg scanning suspended after %d consecutive unsupported rounds; restart the plugin to retry",
				w.unsupportedRounds)
		}
		return agg
	}
	w.unsupportedRounds = 0
	if res.ReadErr != "" {
		// 追平前的读错误：本轮记录按下界如实呈现（Truncated 标注），不丢
		// 已聚合命中。
		logger.Warn("kmsg scan interrupted after %d records: %s", res.Records, res.ReadErr)
		agg.truncated = true
	}
	return agg
}

// onRecord 处理单条 kmsg 记录：排除边界先行 → 逐规则匹配 → 冷却去重 →
// 单轮事件上限 → 事件本地记录（结构化日志）。
func (w *Worker) onRecord(r kmsg.Record, now time.Time, uptimeOK bool, uptimeSec float64, agg *roundAgg) {
	if rules.Excluded(r.Text) {
		return
	}
	for _, rule := range w.engine.MatchRules(r.Text) {
		agg.hits[rule.Name]++
		w.totalHits[rule.Name]++
		if !w.dedup.Allow(rule.Name, now) {
			continue // 冷却窗口内：计入 suppressed（限速保护）
		}
		if len(agg.emitted) >= w.cfg.KmsgRules.MaxEvents {
			// 单轮事件上限：溢出命中计入 overflow（如实计数，不伪造发射）。
			agg.overflow++
			continue
		}
		agg.emitted[rule.Name]++
		w.totalEmitted[rule.Name]++
		ev := Event{
			Kind:       "kernel.log_pattern",
			Rule:       rule.Name,
			Severity:   rule.Severity,
			ObservedAt: formatObservedAt(now, uptimeOK, uptimeSec, r.TimestampUS),
			RecordTSUS: r.TimestampUS,
			Text:       truncText(r.Text),
		}
		logger.Info("event kind=%s rule=%s severity=%s observed_at=%s record_ts_us=%d text=%q",
			ev.Kind, ev.Rule, ev.Severity, ev.ObservedAt, ev.RecordTSUS, ev.Text)
	}
}

// emittedTotals 返回累计发射数快照。
func (w *Worker) emittedTotals() map[string]int64 {
	out := make(map[string]int64, len(w.totalEmitted))
	for k, v := range w.totalEmitted {
		out[k] = v
	}
	return out
}

// dedupSuppress 返回累计抑制数快照（来自冷却去重器）。
func (w *Worker) dedupSuppress() map[string]int64 {
	out := map[string]int64{}
	for _, r := range w.engine.Rules() {
		if n := w.dedup.Suppressed(r.Name); n > 0 {
			out[r.Name] = n
		}
	}
	return out
}

// pushMetrics 推送指标数据（MetricGroup 带插件名，与 kernel-monitor 同口径）。
func (w *Worker) pushMetrics(metrics []*agent.Metric) error {
	if len(metrics) == 0 {
		return nil
	}
	metricData := &agent.MetricsData{
		TsNs: uint64(time.Now().UnixNano()),
		Groups: []*agent.MetricGroup{
			{
				Name:    PluginName,
				Metrics: metrics,
			},
		},
	}
	return sdk.PushMetricsData(PluginName, PluginVersion, map[string]string{}, metricData)
}
