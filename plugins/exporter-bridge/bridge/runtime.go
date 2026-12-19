package bridge

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/exporter-bridge/logger"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// Runtime 是桥接底座的运行时：持有全部启用实例的抓取/拨测循环与子进程
// 管理器，产出 agent.MetricsData（TsNs=抓取时刻）写入 Buffer，由插件
// worker 周期批量推送（sdk.PushMetricsDataBatch）。
//
// 开关纪律：enabled=false 的实例在 NewRuntime 即短路为 disabled 态——
// 不建 supervisor、不起循环、零抓取（用例红绿可判）。
type Runtime struct {
	cfg *AppConfig
	g   Globals
	buf Buffer

	reg     *SeriesRegistry
	client  *http.Client
	sem     chan struct{}
	runs    []*exporterRun
	mu      sync.RWMutex
	states  map[string]*ExporterState
	started atomic.Bool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// firstErrs 收集启动期错误（跨 exporter 重名冲突等），Start 返回给调用方。
	firstErrs []string
}

// Buffer 是 Runtime 产出的汇总数据落点（worker 实现：内存缓冲 + 批量推送）。
type Buffer interface {
	Add(items []*agent.MetricsData)
}

// ExporterState 是实例的运行态快照（诊断/测试断言用）。
type ExporterState struct {
	Name   string
	Status string // disabled | unsupported | conflict | running
	Reason string // unsupported/conflict 原因码
}

// 状态枚举。
const (
	StatusDisabled    = "disabled"
	StatusUnsupported = "unsupported"
	StatusConflict    = "conflict"
	StatusRunning     = "running"
)

// seriesIdleEvictionRounds 是签名 idle 淘汰的抓取周期数（#122）：
// 连续这么多个周期没被认领的签名从冲突注册表里淘汰。
const seriesIdleEvictionRounds = 10

// exporterRun 是一个启用实例的运行时载体。
type exporterRun struct {
	cfg       *Exporter
	scrapeURL string
	baseURL   string
	policy    *Policy
	sup       *Supervisor // exec 型；endpoint 型为 nil
	firstDone chan struct{}
	interval  time.Duration
	dropped   atomic.Int64 // 累计被 max_series 截断的序列数
	skippedH  atomic.Int64 // 累计跳过的 histogram 样本数
	skippedS  atomic.Int64 // 累计跳过的 summary 样本数
	dead      atomic.Bool  // 冲突/永久失败后停止循环
}

// NewRuntime 构造运行时：逐实例做开关判定 + 配置校验 + 能力探测，
// 不满足的实例记 unsupported（结构化原因码），启用且合法的实例建运行单元。
func NewRuntime(cfg *AppConfig, buf Buffer) *Runtime {
	g := cfg.Bridge
	g.fillDefaults()
	rt := &Runtime{
		cfg:    cfg,
		g:      g,
		buf:    buf,
		reg:    NewSeriesRegistry(),
		states: make(map[string]*ExporterState),
		sem:    make(chan struct{}, max(1, g.Concurrency)),
		client: &http.Client{
			Timeout: time.Duration(g.TimeoutSec * float64(time.Second)),
		},
	}
	for _, e := range cfg.Exporters {
		if !e.Enabled {
			rt.setState(e.Name, &ExporterState{Name: e.Name, Status: StatusDisabled})
			continue
		}
		if reason := e.Validate(&g); reason != nil {
			logger.Warn("exporter %q unsupported: %s: %s", e.Name, reason.Code, reason.Detail)
			rt.setState(e.Name, &ExporterState{Name: e.Name, Status: StatusUnsupported, Reason: reason.Code})
			continue
		}
		if ok, detail := e.Requires.Satisfied(); !ok {
			logger.Warn("exporter %q unsupported: %s: %s", e.Name, ReasonCapabilityMissing, detail)
			rt.setState(e.Name, &ExporterState{Name: e.Name, Status: StatusUnsupported, Reason: ReasonCapabilityMissing})
			continue
		}
		policy, err := NewPolicy(e.MetricAllow, e.MetricDeny, e.LabelDeny, e.MaxSeries)
		if err != nil {
			// Validate 已查过正则；防御性兜底。
			rt.setState(e.Name, &ExporterState{Name: e.Name, Status: StatusUnsupported, Reason: ReasonBadMetricFilter})
			continue
		}
		run := &exporterRun{
			cfg:       e,
			scrapeURL: e.ScrapeURL(),
			baseURL:   e.BaseURL(),
			policy:    policy,
			firstDone: make(chan struct{}),
			interval:  time.Duration(e.IntervalSec * float64(time.Second)),
		}
		if e.Exec != nil {
			run.sup = NewSupervisor(e.Name, e.Exec, e.Port, e.ScrapePath, &g)
		}
		rt.runs = append(rt.runs, run)
	}
	return rt
}

func (r *Runtime) setState(name string, st *ExporterState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states[name] = st
}

func (r *Runtime) getState(name string) *ExporterState {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.states[name]
}

// States 返回全部实例状态快照。
func (r *Runtime) States() map[string]ExporterState {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]ExporterState, len(r.states))
	for k, v := range r.states {
		out[k] = *v
	}
	return out
}

// SpawnedTotal 返回累计 spawn 的子进程总数（全实例之和；「零子进程」断言用）。
func (r *Runtime) SpawnedTotal() int64 {
	var n int64
	for _, run := range r.runs {
		if run.sup != nil {
			n += run.sup.SpawnedTotal()
		}
	}
	return n
}

// Start 启动全部运行单元（scrape/probe 循环 + 子进程），并做一轮启动期
// 校验抓取：跨 exporter 重名冲突在此暴露——被冲突方拒绝（conflict 态），
// 健康方照常运行；Start 返回聚合错误（无冲突为 nil）。
func (r *Runtime) Start() error {
	if !r.started.CompareAndSwap(false, true) {
		return fmt.Errorf("runtime already started")
	}
	r.ctx, r.cancel = context.WithCancel(context.Background())

	for _, run := range r.runs {
		if run.sup != nil {
			run.sup.Start(r.ctx)
		}
		for _, p := range run.cfg.Probes {
			r.wg.Add(1)
			go r.probeLoop(run, p)
		}
		r.wg.Add(1)
		go r.scrapeLoop(run)
	}
	// unsupported 实例进自观测序列（enabled 但能力缺失/配置拒绝——可见、
	// 可诊断；disabled 实例不产生任何序列）。
	for _, e := range r.cfg.Exporters {
		if st := r.getState(e.Name); st != nil && st.Status == StatusUnsupported {
			r.emitUnsupported(e.Name, st.Reason)
		}
	}
	return r.awaitFirstRound()
}

// awaitFirstRound 等待每个实例完成首次抓取尝试（有界超时），聚合冲突错误。
func (r *Runtime) awaitFirstRound() error {
	if len(r.runs) == 0 {
		return nil
	}
	timeout := time.Duration(r.g.HealthTimeoutSec+r.g.TimeoutSec)*time.Second + 5*time.Second
	done := make(chan struct{}, len(r.runs))
	for _, run := range r.runs {
		go func(run *exporterRun) {
			select {
			case <-run.firstDone:
				done <- struct{}{}
			case <-r.ctx.Done():
			}
		}(run)
	}
	for i := 0; i < len(r.runs); i++ {
		select {
		case <-done:
		case <-time.After(timeout):
			return fmt.Errorf("first scrape round timed out after %s", timeout)
		}
	}
	r.mu.Lock()
	errs := r.firstErrs
	r.mu.Unlock()
	if len(errs) > 0 {
		return fmt.Errorf("exporter bridge startup rejected: %s", strings.Join(errs, "; "))
	}
	return nil
}

// Stop 取消一切循环并回收全部子进程（SIGTERM → 宽限 → SIGKILL）。
func (r *Runtime) Stop() {
	if r.cancel != nil {
		r.cancel()
	}
	r.wg.Wait()
	for _, run := range r.runs {
		if run.sup != nil {
			run.sup.Stop()
		}
	}
}

// scrapeLoop 是单实例抓取循环：等子进程就绪（exec 型）→ 首轮校验抓取 →
// 周期抓取；冲突/永久失败后退出（不空转）。首轮抓取一完成即关闭
// firstDone（启动期冲突检测的屏障），循环退出时幂等兜底。
func (r *Runtime) scrapeLoop(run *exporterRun) {
	defer r.wg.Done()
	first := sync.OnceFunc(func() { close(run.firstDone) })
	defer first()

	if run.sup != nil {
		if !r.waitSourceReady(run) {
			return
		}
	}
	r.setState(run.cfg.Name, &ExporterState{Name: run.cfg.Name, Status: StatusRunning})
	r.round(run)
	first()
	if run.dead.Load() || r.ctx.Err() != nil {
		return
	}
	ticker := time.NewTicker(run.interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			if run.sup != nil {
				if reason, ok := run.sup.Permanent(); ok {
					reasonCopy := reason
					r.markUnsupported(run, &reasonCopy)
					return
				}
			}
			r.round(run)
			if run.dead.Load() {
				return
			}
		}
	}
}

// waitSourceReady 等待 exec 型子进程健康或永久失败；长期不健康 →
// unsupported（停 supervisor，不空转）。
func (r *Runtime) waitSourceReady(run *exporterRun) bool {
	poll := time.Duration(r.g.HealthPollMs) * time.Millisecond
	deadline := time.Now().Add(time.Duration(r.g.HealthTimeoutSec+float64(r.g.RestartBackoffMaxMs)/1000)*time.Second + 10*time.Second)
	for {
		if run.sup.Ready() {
			return true
		}
		if reason, ok := run.sup.Permanent(); ok {
			reasonCopy := reason
			r.markUnsupported(run, &reasonCopy)
			return false
		}
		if r.ctx.Err() != nil {
			return false
		}
		if time.Now().After(deadline) {
			r.markUnsupported(run, &UnsupportedReason{ReasonSourceUnready,
				fmt.Sprintf("source %s not healthy in time", run.scrapeURL)})
			run.sup.Stop()
			return false
		}
		if !sleepCtx(r.ctx, poll) {
			return false
		}
	}
}

// round 执行一轮抓取：fetch → parse → 策略过滤 → 冲突注册 → 截断 →
// 组 MetricsData 入 Buffer + 自观测序列。
func (r *Runtime) round(run *exporterRun) {
	r.sem <- struct{}{}
	defer func() { <-r.sem }()

	// 签名淘汰（#122）：连续多个抓取周期未被再认领的签名出表，
	// 标签值抖动的 exporter 不再让冲突注册表无界增长。
	r.reg.SweepIdle(seriesIdleEvictionRounds * run.interval)

	start := time.Now()
	body, err := Fetch(r.ctx, r.client, run.scrapeURL, r.g.MaxBodyBytes)
	dur := time.Since(start).Seconds()
	if err != nil {
		r.recordScrapeFailure(run, err, dur)
		return
	}
	samples, skips, err := ParseText(body)
	if err != nil {
		r.recordScrapeFailure(run, fmt.Errorf("parse %s: %w", run.scrapeURL, err), dur)
		return
	}
	run.skippedH.Add(int64(skips.Histogram))
	run.skippedS.Add(int64(skips.Summary))

	ts := uint64(time.Now().UnixNano()) // TsNs = 抓取时刻
	trunc := NewTruncator(run.cfg.MaxSeries)
	seen := make(map[string]bool, len(samples))
	metrics := make([]*agent.Metric, 0, len(samples))
	conflict := false
	for _, s := range samples {
		if !run.policy.AllowName(s.Name) {
			continue
		}
		labels := run.policy.FilterLabels(s.Labels)
		sig := SeriesSignature(s.Name, labels)
		if seen[sig] {
			continue // 同一 exporter 内的重复序列：幂等跳过
		}
		if err := r.reg.Claim(run.cfg.Name, s.Name, labels); err != nil {
			r.markConflict(run, err)
			conflict = true
			break
		}
		seen[sig] = true
		if !trunc.Allow() {
			continue
		}
		v := s.Value
		metrics = append(metrics, &agent.Metric{
			Name:     s.Name,
			NumValue: &v,
			TsNs:     ts,
			Tags:     labels,
		})
	}
	if conflict {
		return
	}
	run.dropped.Add(int64(trunc.Dropped))
	if trunc.Dropped > 0 {
		logger.Warn("exporter %q max_series %d reached: dropped %d series this round (total %d)",
			run.cfg.Name, run.cfg.MaxSeries, trunc.Dropped, run.dropped.Load())
	}
	if len(metrics) > 0 {
		r.buf.Add(chunkItems(metrics, ts))
	}
	r.emitScrapeSelf(run, 1, "", dur, len(metrics))
}

func (r *Runtime) recordScrapeFailure(run *exporterRun, err error, dur float64) {
	logger.Warn("exporter %q scrape failed: %v", run.cfg.Name, err)
	r.emitScrapeSelf(run, 0, err.Error(), dur, 0)
}

// probeLoop 是单条拨测项的调度循环（#98）：按 interval 周期
// GET <base>/probe?target=&module=，解析返回文本转指标（标签 target/module）。
func (r *Runtime) probeLoop(run *exporterRun, p *Probe) {
	defer r.wg.Done()
	interval := time.Duration(p.IntervalSec * float64(time.Second))
	r.probeRound(run, p)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			r.probeRound(run, p)
		}
	}
}

func (r *Runtime) probeRound(run *exporterRun, p *Probe) {
	if run.dead.Load() {
		return
	}
	r.sem <- struct{}{}
	defer func() { <-r.sem }()

	probeURL := fmt.Sprintf("%s/probe?target=%s&module=%s",
		run.baseURL, url.QueryEscape(p.Target), url.QueryEscape(p.Module))
	start := time.Now()
	body, err := Fetch(r.ctx, r.client, probeURL, r.g.MaxBodyBytes)
	dur := time.Since(start).Seconds()
	if err != nil {
		logger.Warn("exporter %q probe %s/%s failed: %v", run.cfg.Name, p.Target, p.Module, err)
		r.emitProbeSelf(run, p, 0, err.Error(), dur)
		return
	}
	samples, _, err := ParseText(body)
	if err != nil {
		logger.Warn("exporter %q probe %s/%s parse failed: %v", run.cfg.Name, p.Target, p.Module, err)
		r.emitProbeSelf(run, p, 0, err.Error(), dur)
		return
	}
	ts := uint64(time.Now().UnixNano())
	var metrics []*agent.Metric
	for _, s := range samples {
		if err := r.reg.Claim(run.cfg.Name, s.Name, s.Labels); err != nil {
			// probe 序列签名含 target/module 标签，正常不会冲突；防御兜底。
			logger.Warn("exporter %q probe series conflict: %v", run.cfg.Name, err)
			continue
		}
		tags := make(map[string]string, len(s.Labels)+2)
		for k, v := range s.Labels {
			tags[k] = v
		}
		tags["target"] = p.Target
		tags["module"] = p.Module
		v := s.Value
		metrics = append(metrics, &agent.Metric{Name: s.Name, NumValue: &v, TsNs: ts, Tags: tags})
	}
	if len(metrics) > 0 {
		r.buf.Add(chunkItems(metrics, ts))
	}
	r.emitProbeSelf(run, p, 1, "", dur)
}

// markConflict 标记冲突实例：conflict 态 + 停抓取 + 回收子进程 + 自观测。
func (r *Runtime) markConflict(run *exporterRun, err error) {
	run.dead.Store(true)
	r.reg.Release(run.cfg.Name) // 归还签名，同批无二次占用
	r.setState(run.cfg.Name, &ExporterState{Name: run.cfg.Name, Status: StatusConflict, Reason: ReasonDuplicateSeries})
	r.mu.Lock()
	r.firstErrs = append(r.firstErrs, err.Error())
	r.mu.Unlock()
	logger.Error("exporter %q rejected: %v", run.cfg.Name, err)
	r.emitUnsupported(run.cfg.Name, ReasonDuplicateSeries)
	if run.sup != nil {
		run.sup.Stop()
	}
}

// markUnsupported 标记运行期 unsupported（exec 永久失败 / 长期不健康）。
func (r *Runtime) markUnsupported(run *exporterRun, reason *UnsupportedReason) {
	run.dead.Store(true)
	r.reg.Release(run.cfg.Name)
	r.setState(run.cfg.Name, &ExporterState{Name: run.cfg.Name, Status: StatusUnsupported, Reason: reason.Code})
	logger.Error("exporter %q unsupported: %s: %s", run.cfg.Name, reason.Code, reason.Detail)
	r.emitUnsupported(run.cfg.Name, reason.Code)
	if run.sup != nil {
		run.sup.Stop()
	}
}

// chunkItems 把一轮指标切成 ≤ChunkMetrics 条的多个 MetricsData
// （PushMetricsDataBatch 单帧 200KB；单条目过大整批报错，先切防超限）。
func chunkItems(metrics []*agent.Metric, ts uint64) []*agent.MetricsData {
	items := make([]*agent.MetricsData, 0, (len(metrics)+ChunkMetrics-1)/ChunkMetrics)
	for len(metrics) > 0 {
		n := len(metrics)
		if n > ChunkMetrics {
			n = ChunkMetrics
		}
		chunk := metrics[:n]
		metrics = metrics[n:]
		items = append(items, &agent.MetricsData{
			TsNs: ts,
			Groups: []*agent.MetricGroup{
				{Name: GroupName, Metrics: chunk},
			},
		})
	}
	return items
}

func f64p(v float64) *float64 { return &v }

// emitScrapeSelf 输出一轮抓取的自观测序列（有界：标签仅 exporter/kind）。
func (r *Runtime) emitScrapeSelf(run *exporterRun, success float64, errMsg string, dur float64, series int) {
	name := run.cfg.Name
	ts := uint64(time.Now().UnixNano())
	metrics := []*agent.Metric{
		{Name: MetricExporterUp, NumValue: f64p(1), TsNs: ts, Tags: map[string]string{"exporter": name}},
		{Name: MetricScrapeDuration, NumValue: f64p(dur), TsNs: ts, Tags: map[string]string{"exporter": name}},
		{Name: MetricScrapeSuccess, NumValue: f64p(success), TsNs: ts, Tags: map[string]string{"exporter": name}},
		{Name: MetricScrapeSeries, NumValue: f64p(float64(series)), TsNs: ts, Tags: map[string]string{"exporter": name}},
		{Name: MetricScrapeDroppedTotal, NumValue: f64p(float64(run.dropped.Load())), TsNs: ts, Tags: map[string]string{"exporter": name}},
	}
	if skips := run.skippedH.Load(); skips > 0 {
		metrics = append(metrics, &agent.Metric{Name: MetricScrapeSkippedTotal, NumValue: f64p(float64(skips)),
			TsNs: ts, Tags: map[string]string{"exporter": name, "kind": "histogram"}})
	}
	if skips := run.skippedS.Load(); skips > 0 {
		metrics = append(metrics, &agent.Metric{Name: MetricScrapeSkippedTotal, NumValue: f64p(float64(skips)),
			TsNs: ts, Tags: map[string]string{"exporter": name, "kind": "summary"}})
	}
	if errMsg != "" {
		metrics = append(metrics, &agent.Metric{Name: MetricScrapeError, StrValue: &errMsg,
			TsNs: ts, Tags: map[string]string{"exporter": name}})
	}
	r.buf.Add(chunkItems(metrics, ts))
}

func (r *Runtime) emitProbeSelf(run *exporterRun, p *Probe, success float64, errMsg string, dur float64) {
	ts := uint64(time.Now().UnixNano())
	tags := map[string]string{"exporter": run.cfg.Name, "target": p.Target, "module": p.Module}
	metrics := []*agent.Metric{
		{Name: MetricProbeScrapeSuccess, NumValue: f64p(success), TsNs: ts, Tags: tags},
		{Name: MetricProbeScrapeDuration, NumValue: f64p(dur), TsNs: ts, Tags: tags},
	}
	if errMsg != "" {
		metrics = append(metrics, &agent.Metric{Name: MetricProbeError, StrValue: &errMsg, TsNs: ts, Tags: tags})
	}
	r.buf.Add(chunkItems(metrics, ts))
}

// emitUnsupported 输出 unsupported 自观测序列（reason 标签有界枚举）。
func (r *Runtime) emitUnsupported(name, reason string) {
	ts := uint64(time.Now().UnixNano())
	r.buf.Add(chunkItems([]*agent.Metric{{
		Name:     MetricExporterUnsupported,
		NumValue: f64p(1),
		TsNs:     ts,
		Tags:     map[string]string{"exporter": name, "reason": reason},
	}}, ts))
}
