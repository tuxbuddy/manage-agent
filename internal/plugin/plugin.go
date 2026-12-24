package plugin

import (
	"fmt"
	"math/rand"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-plugins/sdk"
)

// isFileExist 判断 path 是否存在（文件或目录），os.Stat 无错即视为存在。
func isFileExist(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// 插件运行模式（issue #7）。取值是配置契约的一部分，只增不改。
const (
	// ModeCron 是默认模式：cron 到点拉起、超时回收（历史语义）。
	ModeCron = "cron"
	// ModeDaemon 是常驻模式：不参与 cron 周期拉起，由 Manager 负责
	// Start → Supervise → Stop，崩溃按退避自动重启，停机走优雅退出协议。
	ModeDaemon = "daemon"
)

// Plugin 插件配置
type Plugin struct {
	Name        string `json:"name" yaml:"name" toml:"name"`
	Version     string `json:"version" yaml:"version" toml:"version"`
	Cron        string `json:"cron" yaml:"cron" toml:"cron"`
	ExecPath    string `json:"exec_path" yaml:"exec_path" toml:"exec_path"`
	Args        string `json:"args" yaml:"args" toml:"args"`
	Timeout     int    `json:"timeout" yaml:"timeout" toml:"timeout"`
	Enable      bool   `json:"enable" yaml:"enable" toml:"enable"`
	RunOnBoot   bool   `json:"run_on_boot" yaml:"run_on_boot" toml:"run_on_boot"`
	Description string `json:"description" yaml:"description" toml:"description"`
	// Mode 是运行模式（issue #7）：cron（默认，历史语义）或 daemon。
	// 留空且 timeout < 0 时仍按「cron 调度的常驻进程」处理（历史行为：
	// cron 到点时若已在跑则跳过），不自动升级为 daemon。
	Mode string `json:"mode" yaml:"mode" toml:"mode"`
	// ShutdownGraceSec 是 daemon 插件优雅退出的宽限期（秒）：SIGTERM 后
	// 等待插件卸载探针、flush 数据并自行退出的时间；超时才 SIGKILL。
	// <=0 时取 DefaultShutdownGraceSec。仅 daemon 模式使用。
	ShutdownGraceSec int `json:"shutdown_grace_sec" yaml:"shutdown_grace_sec" toml:"shutdown_grace_sec"`
	// RunAsUID / RunAsGid 是插件子进程的降权运行身份（issue #5：
	// 采集进程不以特权运行）。nil = 继承 agent 身份（历史行为，BPF 探针
	// 类特权插件需要）；仅设置 UID 时 GID 取同值（service 用户惯例）。
	RunAsUID *int `json:"run_as_uid,omitempty" yaml:"run_as_uid,omitempty" toml:"run_as_uid,omitempty"`
	RunAsGid *int `json:"run_as_gid,omitempty" yaml:"run_as_gid,omitempty" toml:"run_as_gid,omitempty"`
	// SDKVersion 是插件声明的 SDK 协议版本（issue #6）。0/缺省 = 旧版
	// 插件，走缺省兼容路径（absent-field default）；声明了但不落在 agent
	// 支持范围内时加载被明确拒绝（见 Validate）。
	SDKVersion int `json:"sdk_version,omitempty" yaml:"sdk_version,omitempty" toml:"sdk_version,omitempty"`
	// Capabilities 是插件能力声明（issue #6）：机器可读的「能做什么、
	// 风险级别、是否需要审批、运行前置条件」。与 SDK 握手载荷、控制面
	// 插件清单共用同一份模型（manage-plugins/sdk.Capabilities）。
	Capabilities *sdk.Capabilities `json:"capabilities,omitempty" yaml:"capabilities,omitempty" toml:"capabilities,omitempty"`
	// SourcePath 是插件配置文件路径，用于 enable/disable 时回写；不参与序列化。
	SourcePath string `json:"-" yaml:"-" toml:"-"`
	// jitter 是从旧 6 段（带秒）表达式的秒位折算出的固定运行时抖动，
	// 错峰语义等价迁移到 5 段方言后由调度循环在到点时追加；不参与序列化。
	jitter time.Duration
	log    logx.Logger
}

// DefaultShutdownGraceSec 是 daemon 插件 SIGTERM 后等待自行退出的默认宽限。
const DefaultShutdownGraceSec = 10

// IsDaemon 报告插件是否为常驻 daemon 模式（显式 mode: daemon）。
// 历史 timeout < 0 的「cron 调度常驻进程」不算 daemon——保持兼容语义，
// 需要完整守护生命周期的插件应显式声明 mode: daemon。
func (p *Plugin) IsDaemon() bool {
	return p.Mode == ModeDaemon
}

// ShutdownGrace 返回 daemon 优雅退出宽限期；<=0 取默认值，上限 120s。
func (p *Plugin) ShutdownGrace() time.Duration {
	sec := p.ShutdownGraceSec
	if sec <= 0 {
		sec = DefaultShutdownGraceSec
	}
	if sec > 120 {
		sec = 120
	}
	return time.Duration(sec) * time.Second
}

// Validate 插件配置校验
func (p *Plugin) Validate() error {
	if p.Name == "" {
		return fmt.Errorf("module config: name is required")
	}
	if p.ExecPath == "" {
		return fmt.Errorf("module %q: exec_path is required", p.Name)
	}

	if !isFileExist(p.ExecPath) {
		return fmt.Errorf("module %q: exec_path does not exist", p.Name)
	}

	switch p.Mode {
	case "", ModeCron, ModeDaemon:
	default:
		return fmt.Errorf("module %q: unknown mode %q (want %q or %q)", p.Name, p.Mode, ModeCron, ModeDaemon)
	}

	// daemon 模式下 cron 可选（不参与 cron 周期拉起）；给了也校验形态，
	// 便于将来把 cron 用作健康检查排期之类的扩展。
	if p.Cron != "" || !p.IsDaemon() {
		if p.Cron == "" {
			return fmt.Errorf("module %q: cron is required", p.Name)
		}

		// 处理cron表达式中的随机部分，保证同一进程生命周期内生成的随机值是固定的（启动时确定）
		cronExpr, err := p.EvaluateCronExpr()
		if err != nil {
			return fmt.Errorf("module %q: cron expression is invalid: %v", p.Name, err)
		}
		p.log.Debug("Evaluated cron expression", "cron", cronExpr)

		// 收敛到 5 段方言：旧 6 段（带秒）存量写法剥掉秒位，秒级错峰折算成
		// 固定运行时抖动（语义等价），非常量秒位降级为分钟粒度并告警。
		normalized, jitter, degraded, err := NormalizeCronSpec(cronExpr)
		if err != nil {
			return fmt.Errorf("module %q: cron expression is invalid: %v", p.Name, err)
		}
		if degraded {
			p.log.Warn("cron seconds field dropped: sub-minute cadence degrades to minute granularity",
				"plugin", p.Name, "cron", cronExpr)
		}
		p.Cron = normalized
		p.jitter = jitter
	}

	// timeout > 7200 的截断只针对 cron 模式：daemon 由守护循环接管生命周期，
	// 不受超时回收，也绝不能被上限截断（issue #7 验收）。timeout < 0 的
	// 历史常驻语义不受影响。
	if !p.IsDaemon() && p.Timeout > 7200 {
		p.log.Warn("timeout is too long, setting to 7200",
			"name", p.Name, "timeout", p.Timeout)
		p.Timeout = 7200
	}

	// SDK 版本协商（issue #6）：声明了版本就必须落在 agent 支持范围内，
	// 不兼容时明确拒绝加载（报错可见），而不是尽力而为地跑一个行为不
	// 可预期的插件。缺省（0）= 旧版插件，保持双向兼容。
	if p.SDKVersion != 0 && !sdk.IsSDKVersionSupported(p.SDKVersion) {
		return fmt.Errorf(
			"module %q: sdk_version %d is not supported (agent supports [%d,%d])",
			p.Name, p.SDKVersion, sdk.MinSupportedSDKVersion, sdk.MaxSupportedSDKVersion)
	}
	if p.Capabilities != nil {
		if !sdk.IsValidRiskLevel(p.Capabilities.RiskLevel) {
			return fmt.Errorf(
				"module %q: capabilities.risk_level %q is invalid (want %q / %q / %q or empty)",
				p.Name, p.Capabilities.RiskLevel, sdk.RiskLevelLow, sdk.RiskLevelMedium, sdk.RiskLevelHigh)
		}
	}
	return nil
}

// ResolvedArgs 返回解析后的参数列表
func (p *Plugin) ResolvedArgs() []string {
	if p.Args == "" {
		return nil
	}
	return strings.Fields(p.Args)
}

// rRangePattern 匹配 R(min-max), 实现随机化范围内的数字
var rRangePattern = regexp.MustCompile(`R\((\d+)-(\d+)\)`)

// EvaluateCronExpr 处理cron表达式中的随机部分
func (p *Plugin) EvaluateCronExpr() (string, error) {
	p.log.Debug("Evaluating cron expression", "cron", p.Cron)
	result := rRangePattern.ReplaceAllStringFunc(p.Cron, func(match string) string {
		groups := rRangePattern.FindStringSubmatch(match)
		if len(groups) != 3 {
			return match
		}
		lo, err1 := strconv.Atoi(groups[1])
		hi, err2 := strconv.Atoi(groups[2])
		if err1 != nil || err2 != nil || lo > hi {
			return match
		}
		return strconv.Itoa(lo + rand.Intn(hi-lo+1))
	})
	return result, nil
}

// NormalizeCronSpec 把插件 cron 表达式收敛为 pkg/timex/cron 的 5 段方言
// （分 时 日 月 周；@every 形态原样透传）。旧 6 段（带秒）存量写法剥掉秒位：
//   - 常量秒（含 R() 展开后的随机秒）→ 折算为等值固定运行时抖动，
//     「随机秒的错峰」语义无损迁移；
//   - 非常量秒位（*/30 等秒级周期）→ 剥位 + degraded=true，调用方告警
//     （退化为分钟粒度；存量配置无此形态）。
//
// Quartz 遗留的 ?（Dom/Dow「无具体值」）按 * 处理。
func NormalizeCronSpec(spec string) (normalized string, jitter time.Duration, degraded bool, err error) {
	// @every 形态（间隔而非日历语义）原样透传，交由 cron.Parse 校验时长。
	if strings.HasPrefix(spec, "@every") {
		return strings.TrimSpace(spec), 0, false, nil
	}
	fields := strings.Fields(spec)
	if len(fields) < 5 || len(fields) > 6 {
		return "", 0, false, fmt.Errorf("expected 5 or 6 fields, got %d: %s", len(fields), spec)
	}
	if len(fields) == 5 {
		normalizeQuartzMarks(fields)
		return strings.Join(fields, " "), 0, false, nil
	}
	// 6 段：秒位要么折算成抖动、要么降级剥离，剩余 5 段原样保留。
	// 非常量秒位（*/30 等秒级周期）剥掉后即「分钟粒度」，频率只降不升。
	if sec, convErr := strconv.Atoi(fields[0]); convErr == nil {
		jitter = time.Duration(sec) * time.Second
	} else {
		degraded = true
	}
	rest := fields[1:]
	normalizeQuartzMarks(rest)
	return strings.Join(rest, " "), jitter, degraded, nil
}

// normalizeQuartzMarks 原地把 Quartz 遗留的 ?（Dom/Dow「无具体值」）替换为 *。
func normalizeQuartzMarks(fields []string) {
	for i, f := range fields {
		fields[i] = strings.ReplaceAll(f, "?", "*")
	}
}
