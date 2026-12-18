package reconcile

import (
	"github.com/oekit/concurrency/retry"

	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// DefaultInterval 是周期性对账的默认间隔。刻意不进 config.yaml：对账是
// 节点自愈的内建职责，不暴露成运维可调参数（避免被误关）。
const DefaultInterval = 60 * time.Second

// 退避参数：被拒期望的重试从 10s 起步、指数退避、上限 8min。
// 控制面修复期望（版本变化）后立即重试，不受当前退避窗口约束。
const (
	retryBackoffBase = 10 * time.Second
	retryBackoffMax  = 8 * time.Minute
)

// ReconcileResult 是一次对账的可观测结果。
type ReconcileResult struct {
	// Cause 是触发原因：startup / periodic / reconnect / manual。
	Cause string
	// DriftRestored 为 true 表示磁盘配置与生效态不一致（本地篡改 / 部分
	// 写入 / 损坏），已从内存生效态恢复磁盘。
	DriftRestored bool
	// DriftError 是磁盘不可读时的告警细节。
	DriftError string
	// Applied 是本次因对账而执行的配置应用结果（nil = 期望与实际一致，
	// 无需收敛）。
	Applied *config.ApplyResult
	// Skipped 非 nil 时说明期望存在但本次未重试（退避窗口内）。
	Skipped string
}

// ConvergenceHook 是收敛动作的补偿钩子（manage-agent#28 任务补偿）：
// 对账路径每次成功 apply 后回调。任务域可用它把「被配置变更中断的任务」
// 标记为 reconciled；hook 内不得回调 Applier（会死锁）。
type ConvergenceHook func(res config.ApplyResult, cause string)

// Reconciler 周期性地把节点实际状态收敛到控制面期望状态。
//
// 期望有两个来源：
//   - 意图日志（Journal）里未生效的期望 —— 覆盖「下发中断 / 断线错 /
//     进程崩溃」的 backfill 场景；
//   - 磁盘配置 vs 内存生效态的哈希比较 —— 覆盖「本地篡改 / 部分写入 /
//     磁盘损坏」的 drift 场景（从内存生效态恢复磁盘）。
//
// 生效版本已通过心跳 config_version 上报（manage-agent#27），控制面可以
// 由此看到「节点落后期望 N 个版本」；本 Reconciler 让节点自己追平。
type Reconciler struct {
	applier    *config.Applier
	configPath string
	journal    *Journal
	interval   time.Duration
	log        logx.Logger

	hookMu sync.Mutex
	hooks  []ConvergenceHook

	// nudge 是重连唤醒信号（容量 1，合并连发）：断线恢复后立即对账一次，
	// 补齐断线期间错过的变更，不等下一个周期。
	nudge chan struct{}

	// mu 保护退避状态：CMD_CONFIG_PUSH（重置退避）与对账循环并发。
	mu                  sync.Mutex
	rejectedVersion     string    // 最近一次被拒的期望版本（""= 无）
	rejectedAt          time.Time // 最近一次被拒的时间
	rejectedAttempts    int       // 同一版本连续被拒次数（退避指数）
	restoringDisk       bool      // 正在执行磁盘恢复时避免重入
	driftWarnSuppressed bool      // 同一份漂移只告警一次，避免周期刷屏
}

// NewReconciler 构造对账器。interval <=0 时取 DefaultInterval。
func NewReconciler(applier *config.Applier, configPath string, journal *Journal,
	interval time.Duration, log logx.Logger,
) *Reconciler {
	if interval <= 0 {
		interval = DefaultInterval
	}
	return &Reconciler{
		applier:    applier,
		configPath: configPath,
		journal:    journal,
		interval:   interval,
		log:        log,
		nudge:      make(chan struct{}, 1),
	}
}

// Nudge 唤醒对账循环立即执行一轮（非阻塞，合并连发）。断线重连成功后
// 调用：断线期间错过的期望变更由意图日志补齐（backfill）。
func (r *Reconciler) Nudge(reason string) {
	select {
	case r.nudge <- struct{}{}:
		r.log.Info("reconcile nudged", "reason", reason)
	default:
	}
}

// RegisterHook 登记收敛补偿钩子。
func (r *Reconciler) RegisterHook(fn ConvergenceHook) {
	if fn == nil {
		return
	}
	r.hookMu.Lock()
	defer r.hookMu.Unlock()
	r.hooks = append(r.hooks, fn)
}

// fireHooks 在 goroutine 外同步回调钩子；单个 hook panic 不影响其它 hook
// 与对账主链路。
func (r *Reconciler) fireHooks(res config.ApplyResult, cause string) {
	r.hookMu.Lock()
	hooks := append([]ConvergenceHook(nil), r.hooks...)
	r.hookMu.Unlock()
	for _, fn := range hooks {
		func() {
			defer func() {
				if p := recover(); p != nil {
					r.log.Warn("reconcile hook panicked", "panic", fmt.Sprint(p))
				}
			}()
			fn(res, cause)
		}()
	}
}

// NotifyConfigRejected 供 CMD_CONFIG_PUSH 路径在对账器之外获知拒绝结果：
// 记录被拒版本与时间，让后续对账按退避重试；控制面修复期望（版本变化）
// 时对账立即重试。
func (r *Reconciler) NotifyConfigRejected(version string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if version != r.rejectedVersion {
		r.rejectedAttempts = 0
	}
	r.rejectedVersion = version
	r.rejectedAt = time.Now()
	r.rejectedAttempts++
}

// ResetBackoff 清除退避状态（控制面下发了新期望时调用：rejected-then-fixed
// 立即重试）。version 为空表示无条件清除。
func (r *Reconciler) ResetBackoff(version string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if version == "" || version != r.rejectedVersion {
		r.rejectedVersion = ""
		r.rejectedAttempts = 0
		r.rejectedAt = time.Time{}
	}
}

// Run 运行对账主循环，直到 ctx 取消。启动时立即对账一次（进程重启的
// backfill）；之后按 interval 周期对账，Nudge 可唤醒立即对账。
func (r *Reconciler) Run(ctx context.Context) {
	r.ReconcileOnce("startup")

	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			r.log.Info("config reconciler stopped")
			return
		case <-ticker.C:
			r.ReconcileOnce("periodic")
		case <-r.nudge:
			r.ReconcileOnce("reconnect")
		}
	}
}

// ReconcileOnce 执行一轮对账。步骤：
//  1. 磁盘漂移检测与恢复（实际 ≠ 生效态 → 从内存恢复磁盘）；
//  2. 期望 backfill（意图日志有未生效期望 → 按退避策略重放 apply）。
//
// exported 供测试与重连路径直接调用；并发安全（内部锁 + Applier 自身锁）。
func (r *Reconciler) ReconcileOnce(cause string) ReconcileResult {
	result := ReconcileResult{Cause: cause}
	r.checkDiskDrift(&result)
	r.backfillDesired(&result, cause)
	return result
}

// checkDiskDrift 比较磁盘配置与内存生效态的版本：不一致说明磁盘被本地
// 篡改 / 部分写入 / 损坏，从内存生效态恢复磁盘（幂等：恢复后版本相等，
// 下轮对账不再动作）。磁盘不可读同样视为漂移。
func (r *Reconciler) checkDiskDrift(result *ReconcileResult) {
	r.mu.Lock()
	if r.restoringDisk {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()

	raw, err := os.ReadFile(r.configPath)
	diskVersion := ""
	if err == nil {
		if cfg, perr := config.Parse(raw); perr == nil {
			diskVersion = config.CanonicalVersion(cfg)
		} else {
			err = perr
		}
	}
	if err == nil && diskVersion == r.applier.Version() {
		r.mu.Lock()
		r.driftWarnSuppressed = false
		r.mu.Unlock()
		return
	}

	// 漂移：从内存生效态恢复磁盘。
	wanted, merr := r.applier.Materialize()
	if merr != nil {
		result.DriftError = "materialize applied config: " + merr.Error()
		r.log.Warn("reconcile: cannot restore drifted config", "error", merr.Error())
		return
	}
	r.mu.Lock()
	r.restoringDisk = true
	r.mu.Unlock()
	perr := persistRaw(r.configPath, wanted)
	r.mu.Lock()
	r.restoringDisk = false
	r.mu.Unlock()
	if perr != nil {
		result.DriftError = "restore config file: " + perr.Error()
		r.log.Warn("reconcile: config drift detected; restore failed",
			"path", r.configPath, "error", perr.Error())
		return
	}
	result.DriftRestored = true
	r.mu.Lock()
	suppress := r.driftWarnSuppressed
	r.driftWarnSuppressed = true
	r.mu.Unlock()
	if !suppress {
		// 首次发现漂移才打详细告警（本地篡改是应该被关注的事件）。
		detail := "unreadable or missing"
		if err == nil {
			detail = "version " + diskVersion
		}
		r.log.Warn("reconcile: config drift detected; restored from applied state",
			"path", r.configPath, "disk_state", detail, "applied_version", r.applier.Version())
	}
}

// backfillDesired 处理意图日志里未生效的期望（manage-agent#28：断线期间
// 错过的配置变更在恢复后补齐）。
func (r *Reconciler) backfillDesired(result *ReconcileResult, cause string) {
	rec, err := r.journal.Pending()
	if err != nil {
		result.Skipped = "journal unreadable: " + err.Error()
		r.log.Warn("reconcile: desired journal unreadable", "error", err.Error())
		return
	}
	if rec == nil {
		return
	}
	// 版本相等：期望已生效但记录还没推进（例如 apply 成功与标记之间
	// 崩溃）。自愈为 reconciled —— 不重放（幂等，无副作用），任务补偿
	// 走「标记 reconciled」而非 re-dispatch。
	if rec.Version != "" && rec.Version == r.applier.Version() {
		r.journal.MarkResult(config.ApplyResult{Status: config.ApplyStatusApplied, Version: rec.Version})
		r.log.Info("reconcile: pending desired already applied; marked reconciled", "version", rec.Version)
		return
	}

	// 退避裁决：同一版本被拒后按指数退避；版本变化（控制面修复）立即重试。
	r.mu.Lock()
	if rec.Version == r.rejectedVersion && rec.Version != "" {
		wait := retry.SaturatedBackoff(2*retryBackoffBase, retryBackoffMax, r.rejectedAttempts)
		if time.Since(r.rejectedAt) < wait {
			result.Skipped = fmt.Sprintf("retrying rejected desired %s with backoff (attempt %d)", rec.Version, r.rejectedAttempts)
			r.mu.Unlock()
			return
		}
	} else if rec.Version != r.rejectedVersion {
		// 期望变了：rejected-then-fixed，立即重试。
		r.rejectedVersion = ""
		r.rejectedAttempts = 0
		r.rejectedAt = time.Time{}
	}
	r.mu.Unlock()

	if rec.Version == "" && rec.Raw != nil {
		// 版本为空说明期望载荷本身就解析不过（RecordDesired 时已注定）：
		// 不重放 parse 类永久拒绝，等控制面修复（新版本覆盖记录）。
		result.Skipped = "desired payload is unparsable; waiting for control plane fix"
		return
	}

	res := r.applier.Apply(rec.Raw)
	result.Applied = &res
	switch res.Status {
	case config.ApplyStatusApplied, config.ApplyStatusPendingRestart:
		r.ResetBackoff("")
		r.journal.MarkResult(res)
		r.log.Info("reconcile: backfilled missed config change",
			"cause", cause, "version", res.Version, "status", string(res.Status))
		r.fireHooks(res, cause)
	default:
		// 退避以「期望版本」为键：REJECTED 的 res.Version 是旧生效版本，
		// 不是被拒期望的版本（见 config.Applier.Apply 的拒绝路径）。
		r.NotifyConfigRejected(rec.Version)
		r.journal.MarkResult(res)
		r.log.Warn("reconcile: desired config rejected; will retry with backoff",
			"desired_version", rec.Version, "reject_kind", res.RejectKind, "reason", res.Reason)
	}
}

// persistRaw 原子写配置文件（tmp + rename），供磁盘漂移恢复使用。
// 与 config.Applier.persist 的口径一致：恢复失败时磁盘保持漂移态，
// 下轮对账重试，绝不静默。
func persistRaw(path string, raw []byte) error {
	if path == "" {
		return errors.New("no config path configured")
	}
	tmp := path + ".reconcile.tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write tmp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}
