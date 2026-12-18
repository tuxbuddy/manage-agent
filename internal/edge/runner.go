package edge

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oekit/logx"
	"github.com/oekit/pkg/procx"
	"github.com/oekit/pkg/stringx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/policy"
)

// 计划结果载荷的边界（防止一条快照撑爆 spool/上传预算）。
const (
	// planOutputMax 是单次计划输出的截断上限（字节）。
	planOutputMax = 64 << 10
	// defaultPlanTimeout 是单次计划执行的缺省超时。
	defaultPlanTimeout = 30 * time.Second
)

// PlanResult 是一条本地计划执行的结构化结果（落 spool 的 JSON 载荷）。
type PlanResult struct {
	Plan   string `json:"plan"`
	Kind   string `json:"kind"`
	TS     int64  `json:"ts"`
	OK     bool   `json:"ok"`
	Denied bool   `json:"denied,omitempty"`
	Error  string `json:"error,omitempty"`
	Output string `json:"output,omitempty"`
	// Truncated 表示 Output 已按 planOutputMax 截断。
	Truncated bool `json:"truncated,omitempty"`
}

// Sink 把计划结果落盘（接线方注入：写入遥测 spool events 层，
// 恢复后随既有限速补发链路上报）。返回 error 时该次执行计为 error。
type Sink func(result PlanResult) error

// PluginRunner 驱动已有插件立即跑一轮（接线方注入：PluginController.RunNow）。
// 插件自身数据走 socket → 遥测管道 → spool，离线时自然落盘。
type PluginRunner func(name string) error

// Runner 是本地计划调度器（#43）：
//   - 仅在离线窗口内执行（tracker.Offline()）；
//   - 每条计划按 interval_sec 周期到期执行，enabled=false 跳过；
//   - 执行前过 CheckOfflineAction / CheckOfflineCommand 两道只读闸门；
//   - 结果经 Sink 落遥测 spool（插件类计划由插件管道自行落盘）。
//
// 零值不可用，请用 NewRunner 构造。并发安全。
type Runner struct {
	tracker *Tracker
	pol     *policy.Engine
	sink    Sink
	runPlug PluginRunner
	log     logx.Logger
	nowFn   func() time.Time // 测试注入

	mu      sync.Mutex
	plans   []config.LocalPlanConfig    // 已校验的计划清单（构造后只读）
	lastRun map[string]time.Time        // 计划名 → 上次执行时刻
	runs    map[string]map[string]int64 // 计划名 → result → 计数
	total   atomic.Int64
}

// NewRunner 构造本地计划调度器。tracker/sink 为必需；pol/runPlug/log
// 可为 nil（无策略裁决 / 不支持插件计划 / 无日志）。
func NewRunner(tracker *Tracker, pol *policy.Engine, sink Sink, runPlug PluginRunner, log logx.Logger) *Runner {
	if log == nil {
		log = logx.Nop()
	}
	return &Runner{
		tracker: tracker,
		pol:     pol,
		sink:    sink,
		runPlug: runPlug,
		log:     log,
		nowFn:   time.Now,
		lastRun: map[string]time.Time{},
		runs:    map[string]map[string]int64{},
	}
}

// Run 启动调度循环，直到 ctx 结束。以 1 秒粒度检查到期计划——
// interval_sec 粒度为秒，1s 检查的开销可忽略。
func (r *Runner) Run(ctx context.Context) {
	if r == nil || r.tracker == nil {
		return
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.RunOnce(ctx)
		}
	}
}

// RunOnce 检查全部已声明计划并执行到期者（导出供测试直接驱动）。
// 非离线窗口、计划未启用、周期未到 → 跳过。
func (r *Runner) RunOnce(ctx context.Context) {
	if r == nil || r.tracker == nil || !r.tracker.Offline() {
		return
	}
	now := r.nowFn()
	for _, plan := range r.DeclaredPlans() {
		if !plan.Enabled || plan.IntervalSec <= 0 {
			continue
		}
		r.mu.Lock()
		last, seen := r.lastRun[plan.Name]
		r.mu.Unlock()
		if seen && now.Sub(last) < time.Duration(plan.IntervalSec)*time.Second {
			continue
		}
		r.mu.Lock()
		r.lastRun[plan.Name] = now
		r.mu.Unlock()
		r.execute(ctx, plan, now)
	}
}

// declared 是 NewRunner 时从配置注入的计划清单（构造后只读）。
// 放在独立字段避免 RunOnce 每轮重复校验配置。
func (r *Runner) setPlans(plans []config.LocalPlanConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.plans = plans
}

// DeclaredPlans 返回已声明计划的拷贝。
func (r *Runner) DeclaredPlans() []config.LocalPlanConfig {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]config.LocalPlanConfig, len(r.plans))
	copy(out, r.plans)
	return out
}

// NewRunnerFromConfig 按 edge 配置构造调度器（校验并过滤非法计划）。
func NewRunnerFromConfig(cfg config.EdgeConfig, tracker *Tracker, pol *policy.Engine,
	sink Sink, runPlug PluginRunner, log logx.Logger) *Runner {
	r := NewRunner(tracker, pol, sink, runPlug, log)
	valid := make([]config.LocalPlanConfig, 0, len(cfg.LocalPlans))
	for _, p := range cfg.LocalPlans {
		if err := validatePlan(p); err != nil {
			r.log.Warn("edge local plan rejected", "plan", p.Name, "kind", p.Kind, logx.ErrKey, err)
			continue
		}
		valid = append(valid, p)
	}
	r.setPlans(valid)
	return r
}

// validatePlan 校验单条计划声明：名称非空、周期为正、kind 在只读白名单。
func validatePlan(p config.LocalPlanConfig) error {
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("plan name is required")
	}
	if p.IntervalSec <= 0 {
		return fmt.Errorf("interval_sec must be > 0")
	}
	if !readOnlyActions[strings.TrimSpace(p.Kind)] {
		return fmt.Errorf("kind %q is not in the offline read-only whitelist", p.Kind)
	}
	return nil
}

// execute 执行一条计划：两道只读闸门 → 执行 → Sink 落盘 → 计数。
func (r *Runner) execute(ctx context.Context, plan config.LocalPlanConfig, now time.Time) {
	// 闸门 1：动作级只读白名单 + 本地策略。
	dec := CheckOfflineAction(r.pol, plan.Kind)
	if !dec.Allowed {
		r.count(plan.Name, ResultDenied)
		r.log.Warn("edge local plan denied by offline policy",
			"plan", plan.Name, "kind", plan.Kind, "reason", dec.Reason, "detail", dec.Detail)
		return
	}

	timeout := defaultPlanTimeout
	if plan.TimeoutSec > 0 {
		timeout = time.Duration(plan.TimeoutSec) * time.Second
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// 插件类计划：驱动已有插件，数据走插件管道自行落盘。
	if strings.TrimSpace(plan.Plugin) != "" {
		if r.runPlug == nil {
			r.count(plan.Name, ResultError)
			r.log.Warn("edge local plan needs plugin runner but none wired",
				"plan", plan.Name, "plugin", plan.Plugin)
			return
		}
		if err := r.runPlug(plan.Plugin); err != nil {
			r.count(plan.Name, ResultError)
			r.log.Warn("edge local plan plugin run failed",
				"plan", plan.Name, "plugin", plan.Plugin, logx.ErrKey, err)
			return
		}
		r.count(plan.Name, ResultOk)
		r.log.Info("edge local plan ran plugin", "plan", plan.Name, "plugin", plan.Plugin)
		return
	}

	// 命令类计划：闸门 2（只读前缀 + 本地策略 CheckCommand）。
	cmdline := strings.TrimSpace(plan.Command)
	if cmdline != "" {
		dec := CheckOfflineCommand(r.pol, cmdline)
		if !dec.Allowed {
			r.count(plan.Name, ResultDenied)
			r.log.Warn("edge local plan command denied by offline policy",
				"plan", plan.Name, "reason", dec.Reason, "detail", dec.Detail)
			return
		}
	}

	// 执行：命令走 sh -c（已过只读闸门）；无命令按 kind 用内置只读采集。
	var output string
	var truncated bool
	var execErr error
	if cmdline != "" {
		output, truncated, execErr = runReadOnlyCommand(execCtx, cmdline)
	} else {
		output, execErr = builtinCollect(plan.Kind)
	}

	result := PlanResult{
		Plan:      plan.Name,
		Kind:      plan.Kind,
		TS:        now.Unix(),
		OK:        execErr == nil,
		Output:    output,
		Truncated: truncated,
	}
	if execErr != nil {
		result.Error = execErr.Error()
	}

	// 结果落盘（Sink = 遥测 spool）；落盘失败计 error，但执行事实仍计 ok
	// 与否按执行结果——这里以「执行 + 落盘都成功」为 ok，避免控制面误判
	// 数据已可补发。
	if r.sink != nil {
		if sinkErr := r.sink(result); sinkErr != nil {
			result.OK = false
			if result.Error == "" {
				result.Error = sinkErr.Error()
			} else {
				result.Error += "; sink: " + sinkErr.Error()
			}
			r.count(plan.Name, ResultError)
			r.log.Warn("edge local plan result spool failed",
				"plan", plan.Name, logx.ErrKey, sinkErr)
			return
		}
	}
	if result.OK {
		r.count(plan.Name, ResultOk)
		r.log.Info("edge local plan executed",
			"plan", plan.Name, "kind", plan.Kind, "output_bytes", len(output))
	} else {
		r.count(plan.Name, ResultError)
		r.log.Warn("edge local plan executed with error",
			"plan", plan.Name, "kind", plan.Kind, "error", result.Error)
	}
}

// runReadOnlyCommand 执行已通过只读闸门的命令，截断输出到 planOutputMax。
func runReadOnlyCommand(ctx context.Context, cmdline string) (string, bool, error) {
	cmd := procx.Command(ctx, "sh", "-c", cmdline)
	out, err := cmd.CombinedOutput()
	text, truncated := stringx.TruncBytes(string(out), planOutputMax)
	return text, truncated, err
}

// builtinCollect 是无 command 时的内置只读采集（按 kind 分派）。
// 只读 /proc、uname 类信息，不产生任何系统状态变更。
func builtinCollect(kind string) (string, error) {
	snapshot := map[string]any{
		"kind": kind,
		"ts":   time.Now().Unix(),
	}
	// 尽力而为：字段读不到就跳过（非 Linux 环境不报错）。
	if out, err := exec.Command("uname", "-sr").Output(); err == nil {
		snapshot["uname"] = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("sh", "-c", "cat /proc/loadavg 2>/dev/null || uptime").Output(); err == nil {
		snapshot["load"] = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("sh", "-c", "df -kP 2>/dev/null | head -20").Output(); err == nil {
		snapshot["df"] = strings.TrimSpace(string(out))
	}
	if kind == "diag_snapshot" {
		if out, err := exec.Command("sh", "-c", "dmesg 2>/dev/null | tail -n 50 || true").Output(); err == nil {
			snapshot["dmesg_tail"] = strings.TrimSpace(string(out))
		}
	}
	buf, err := json.Marshal(snapshot)
	if err != nil {
		return "", err
	}
	return string(buf), nil
}

// count 累计一次计划执行结果（plan → result → 计数）。
func (r *Runner) count(plan, result string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.runs[plan] == nil {
		r.runs[plan] = map[string]int64{}
	}
	r.runs[plan][result]++
	r.total.Add(1)
}

// PlanRunStats 返回分计划/结果的计数快照（指标与心跳用）。
func (r *Runner) PlanRunStats() []PlanRunStat {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]PlanRunStat, 0, len(r.runs)*3)
	for plan, byResult := range r.runs {
		for result, n := range byResult {
			out = append(out, PlanRunStat{Plan: plan, Result: result, Count: n})
		}
	}
	return out
}

// RunsTotal 返回本地计划累计执行次数。
func (r *Runner) RunsTotal() int64 {
	if r == nil {
		return 0
	}
	return r.total.Load()
}
