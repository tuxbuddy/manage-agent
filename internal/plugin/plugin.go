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
)

// isFileExist 判断 path 是否存在（文件或目录），os.Stat 无错即视为存在。
func isFileExist(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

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
	// RunAsUID / RunAsGid 是插件子进程的降权运行身份（issue #5：
	// 采集进程不以特权运行）。nil = 继承 agent 身份（历史行为，BPF 探针
	// 类特权插件需要）；仅设置 UID 时 GID 取同值（service 用户惯例）。
	RunAsUID *int `json:"run_as_uid,omitempty" yaml:"run_as_uid,omitempty" toml:"run_as_uid,omitempty"`
	RunAsGid *int `json:"run_as_gid,omitempty" yaml:"run_as_gid,omitempty" toml:"run_as_gid,omitempty"`
	// SourcePath 是插件配置文件路径，用于 enable/disable 时回写；不参与序列化。
	SourcePath string `json:"-" yaml:"-" toml:"-"`
	// jitter 是从旧 6 段（带秒）表达式的秒位折算出的固定运行时抖动，
	// 错峰语义等价迁移到 5 段方言后由调度循环在到点时追加；不参与序列化。
	jitter time.Duration
	log    logx.Logger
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

	if p.Timeout > 7200 {
		p.log.Warn("timeout is too long, setting to 7200",
			"name", p.Name, "timeout", p.Timeout)
		p.Timeout = 7200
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
