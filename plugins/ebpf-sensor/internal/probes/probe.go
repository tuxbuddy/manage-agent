// Package probes 定义 ebpf-sensor 探针的公共生命周期契约。
//
// 每个探针（sched/blockio/tcp/oom）提供：
//   - Check：依据 internal/features 的能力探测报告给出启用/降级决策；
//   - Start：加载并挂载 BPF 程序，启动采集 goroutine（周期读 map 清零 +
//     事件流排空）；
//   - Close：卸载全部 BPF program/link/map（幂等，探针停止后无残留）。
//
// Runner 负责统一编排：能力决策、TTL 看门狗（到期自动卸载，#14 的雏形）、
// 退出时的全量回收，以及 probe.status 本地记录的发射。
package probes

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/cilium/ebpf"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/budget"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
)

// Emitter 是探针输出事件的窄接口（internal/emit.Emitter 满足它，测试可用假件）。
type Emitter interface {
	EmitEvent(kind string, value float64, opts bpfevent.EventOptions) error
	EmitHistogramBatch(kind string, histogramJSON []byte, opts bpfevent.EventOptions, extraArtifact map[string]any) error
	EmitEventArtifactBatch(kind string, value float64, opts bpfevent.EventOptions, artifactName string, artifact map[string]any) error
	EmitSensorRecord(name string, fields map[string]any) error
}

// Options 是 Runner 级配置。
type Options struct {
	// Interval 是聚合窗口（读取内核 per-CPU map 并清零的周期），默认 15s，
	// 允许 15~60s 区间（超出时收敛到边界）。
	Interval time.Duration
	// TTL > 0 时探针在 TTL 到期后自动卸载（看门狗计时，与控制面失联无关）。
	TTL time.Duration
	// Budget 非 nil 时按 map 内存预算核算每个探针（#14）：实现
	// BudgetSpecProvider 的探针在 Start 前以未加载的 CollectionSpec 估算
	// 占用，超预算的探针被拒绝启动并输出结构化 budget.status。
	Budget *budget.Budget
	// OnStarted 在所有探针 Start 完成后调用一次（可选；#83 开销自观测在其
	// 中启动采样循环——此时 BPF 对象已加载，基线快照可立即建立）。
	OnStarted func()
}

// BudgetSpecProvider 是探针可选实现的预算核算接口：返回未加载的
// CollectionSpec（bpf2go 生成的 load*() 即满足），供预算估算。
type BudgetSpecProvider interface {
	SpecForBudget() (*ebpf.CollectionSpec, error)
}

// NormalizedInterval 返回收敛后的采集窗口（15s~60s）。
func (o Options) NormalizedInterval() time.Duration {
	d := o.Interval
	if d <= 0 {
		return 15 * time.Second
	}
	if d < 15*time.Second {
		return 15 * time.Second
	}
	if d > 60*time.Second {
		return 60 * time.Second
	}
	return d
}

// Decision 是探针在当前内核上的启用决策（与 features.ProbeDecision 对齐）。
type Decision struct {
	Enabled   bool
	Transport features.Transport
	Reason    string
}

// Probe 是单个探针的公共契约。
type Probe interface {
	// Name 返回探针标识（与 features.DefaultRequirements 的名字一致）。
	Name() string
	// Check 依据能力报告给出决策；Decision.Enabled=false 时探针不会被启动。
	Check(rep features.Report) Decision
	// Start 加载并挂载 BPF 对象并开始采集；ctx 结束时探针退出采集循环，
	// BPF 资源释放必须由 Close 完成（幂等）。
	Start(ctx context.Context) error
	// Close 卸载全部 BPF 资源。
	Close() error
}

// statusProbe 包装 Probe，向 Emitter 发射 probe.status 本地记录。
type statusProbe struct {
	p  Probe
	em Emitter
}

func (s statusProbe) Start(ctx context.Context) error {
	err := s.p.Start(ctx)
	fields := map[string]any{"probe": s.p.Name(), "phase": "started"}
	if err != nil {
		fields["phase"] = "failed"
		fields["reason"] = err.Error()
	}
	_ = s.em.EmitSensorRecord("probe.status", fields)
	return err
}

func (s statusProbe) Close() error {
	err := s.p.Close()
	fields := map[string]any{"probe": s.p.Name(), "phase": "closed"}
	if err != nil {
		fields["phase"] = "close-failed"
		fields["reason"] = err.Error()
	}
	_ = s.em.EmitSensorRecord("probe.status", fields)
	return err
}

func (s statusProbe) Name() string                     { return s.p.Name() }
func (s statusProbe) Check(r features.Report) Decision { return s.p.Check(r) }

// Run 启动所有通过能力检查的探针并阻塞，直到 ctx 结束。
// opts.TTL > 0 时每个探针由独立看门狗计时，到期强制卸载。
// 返回值是首个探针启动错误（其余探针不受影响，仍会运行并正常回收）。
func Run(ctx context.Context, list []Probe, rep features.Report, opts Options, em Emitter) error {
	if em == nil {
		return fmt.Errorf("probes: Emitter 不能为空")
	}

	var (
		wg       sync.WaitGroup
		startErr error
		started  int
	)

	for _, p := range list {
		dec := p.Check(rep)
		if !dec.Enabled {
			_ = em.EmitSensorRecord("probe.status", map[string]any{
				"probe":  p.Name(),
				"phase":  "skipped",
				"reason": dec.Reason,
			})
			continue
		}
		// #14：map 内存预算核算（实现 BudgetSpecProvider 的探针才参与）。
		if opts.Budget != nil {
			if provider, ok := p.(BudgetSpecProvider); ok {
				spec, err := provider.SpecForBudget()
				if err != nil {
					_ = em.EmitSensorRecord("probe.status", map[string]any{
						"probe":  p.Name(),
						"phase":  "skipped",
						"reason": "budget spec unavailable: " + err.Error(),
					})
					continue
				}
				est := budget.EstimateSpec(spec, 0)
				if err := opts.Budget.Reserve(p.Name(), est); err != nil {
					_ = em.EmitSensorRecord("probe.status", map[string]any{
						"probe":  p.Name(),
						"phase":  "skipped",
						"reason": err.Error(),
					})
					_ = em.EmitSensorRecord("budget.status", map[string]any{
						"phase":    "overload",
						"probe":    p.Name(),
						"estimate": est,
						"reserved": opts.Budget.Used(),
						"limit":    opts.Budget.Limit(),
						"action":   "probe rejected (structured overload status)",
					})
					continue
				}
				_ = em.EmitSensorRecord("budget.status", map[string]any{
					"phase":    "reserved",
					"probe":    p.Name(),
					"estimate": est,
					"reserved": opts.Budget.Used(),
					"limit":    opts.Budget.Limit(),
				})
			}
		}
		pctx, cancel := context.WithCancel(ctx)
		sp := statusProbe{p: p, em: em}
		if err := sp.Start(pctx); err != nil {
			cancel()
			if startErr == nil {
				startErr = fmt.Errorf("probe %s: %w", p.Name(), err)
			}
			continue
		}
		wg.Add(1)
		started++
		go func(c context.CancelFunc) {
			defer wg.Done()
			<-pctx.Done()
			_ = sp.Close()
			c()
		}(cancel)
		if opts.TTL > 0 {
			wg.Add(1)
			go func(c context.CancelFunc) {
				defer wg.Done()
				t := time.NewTimer(opts.TTL)
				defer t.Stop()
				select {
				case <-t.C:
					_ = em.EmitSensorRecord("probe.status", map[string]any{
						"probe": p.Name(),
						"phase": "ttl-expired",
						"ttl_s": opts.TTL.Seconds(),
					})
					c()
				case <-pctx.Done():
				}
			}(cancel)
		}
	}

	// 没有任何探针被启动（全部降级/禁用）时直接返回，不做无意义的常驻。
	if started == 0 {
		return startErr
	}
	if opts.OnStarted != nil {
		opts.OnStarted()
	}

	// 等待 ctx 结束（或全部 TTL 到期）后回收所有探针。
	<-ctx.Done()
	wg.Wait()
	return startErr
}

// HostnameResourceID 返回节点主机名作为 resource_id；失败时返回 "unknown-host"。
func HostnameResourceID() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown-host"
	}
	return h
}
