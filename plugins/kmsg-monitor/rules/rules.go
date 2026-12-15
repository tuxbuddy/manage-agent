// Package rules 是 kmsg-monitor 的内核日志规则引擎（manage-agent#89）：
// 预置内核错误模式集 + 可配置 overrides（yml 规则集非空即整体替换内置集）+
// 每规则冷却去重。
//
// 与既有事件源的边界（明确排除，避免同一事件两条路重复上报）：
//   - 块层 I/O error（blk_update_request / Buffer I/O error / end_request）
//     → disk-health #44 的 kmsg 兜底已覆盖（blockio.error 证据 +
//     disk_health.kmsg_io_errors 指标）；
//   - hung task（INFO: task … blocked for more than …）与 soft lockup
//     → ebpf-sensor #73 的 hungtask / softlockup 探针已覆盖（探针有精确
//     进程/CPU 上下文，日志行只是旁证）；
//   - OOM（Out of memory / invoked oom-killer）→ ebpf-sensor OOM 探针已覆盖。
//
// 命中判定：排除模式先行（命中排除的行不进规则匹配），其余行逐条过启用
// 规则（Go 正则，区分大小写——内核消息措辞固定，避免误报）。
package rules

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// 严重度口径（契约证据 quality 无关，仅事件分级）。
const (
	SeverityWarn     = "warn"
	SeverityCritical = "critical"
)

// Spec 是规则声明（yml rules 列表项 / 内置集声明）：name + pattern（Go
// 正则）+ severity（warn/critical，空按 warn）。
type Spec struct {
	Name     string `yaml:"name"`
	Pattern  string `yaml:"pattern"`
	Severity string `yaml:"severity"`
}

// BuiltinSpecs 是预置内核错误模式集（#89 D3：内核 fatal 类优先）。逐条
// 注明与既有探针/插件的边界；块层 I/O error、hung task、soft lockup、OOM
// 见包注释（排除名单在 Excluded，不在此重复）。
func BuiltinSpecs() []Spec {
	return []Spec{
		{
			// "kernel BUG at mm/swap.c:123!" 等内核断言失败（fatal）。
			Name: "kernel_bug", Pattern: `kernel BUG`, Severity: SeverityCritical,
		},
		{
			// oops 两形态：显式 "Oops:" 头与页错误类
			// "BUG: unable to handle kernel ..."（soft lockup 的
			// "BUG: soft lockup" 由排除名单先行剔除）。
			Name: "kernel_oops", Pattern: `Oops|BUG: unable to handle`, Severity: SeverityCritical,
		},
		{
			// "EXT4-fs error (device sda1): ext4_find_entry:1637: inode #2: comm ls: bad entry in directory..."
			Name: "ext4_fs_error", Pattern: `EXT4-fs error`, Severity: SeverityCritical,
		},
		{
			// XFS 错误形态（挂载 INFO 行不带这些措辞，不误报）：
			//   XFS (sdb): Internal error XFS_WANT_CORRUPTED_GOTO...
			//   XFS (sdb1): metadata I/O error in "xfs_trans_read_buf_map"...
			//   XFS (dm-0): xfs_log_force: error -5 returned
			//   XFS (sdb1): xfs_do_force_shutdown(0x2) called from...
			Name:     "xfs_fs_error",
			Pattern:  `XFS \([^)]*\): .*(Internal error|metadata I/O error|xfs_log_force: error|force_shutdown|Corrupting|corruption)`,
			Severity: SeverityCritical,
		},
		{
			// 只读挂载两形态：write 报错 "Read-only file system" 与
			// ext4 出错自保 "Remounting filesystem read-only"（#88 在
			// 指标面以 fs_readonly 呈现同一信号的当前态，事件面互补）。
			Name:     "readonly_fs",
			Pattern:  `Read-only file system|Remounting filesystem read-only`,
			Severity: SeverityCritical,
		},
		{
			// PCIe AER：pcieport "AER: Corrected/Uncorrected error ..." 与
			// "PCIe Bus Error: severity=..."（corrected 也值得事件面可见，
			// 指标面 rate 由控制面决定）。
			Name: "pcie_aer", Pattern: `AER: |PCIe Bus Error`, Severity: SeverityWarn,
		},
		{
			// MCE 三形态：mce 记录头 / mcelog 摘要 / 老内核异常头。
			//   mce: [Hardware Error]: Machine check events logged
			//   CPU 1: Machine Check Exception: 0000000000000004
			Name:     "mce",
			Pattern:  `mce: \[Hardware Error\]|Machine check events logged|Machine Check Exception`,
			Severity: SeverityCritical,
		},
		{
			// RCU stall："rcu: INFO: rcu_preempt self-detected stalls on CPUs" /
			// "INFO: rcu_sched detected stalls on CPUs/tasks"。
			Name: "rcu_stall", Pattern: `rcu.*stall`, Severity: SeverityWarn,
		},
		{
			// 网卡发送队列超时："NETDEV WATCHDOG: eth0 (igb): transmit queue 0 timed out"。
			Name: "netdev_watchdog", Pattern: `NETDEV WATCHDOG`, Severity: SeverityWarn,
		},
	}
}

// excludedPatterns 是明确排除的行（命中即不进规则匹配）。逐条注明归属
// 事件源——这是 #89「与既有 eBPF / disk-health 事件边界」的落地。
var excludedPatterns = []string{
	// 块层 I/O error → disk-health #44 kmsg 兜底（blockio.error）。
	"blk_update_request: I/O error",
	"Buffer I/O error",
	"end_request: I/O error",
	// hung task → ebpf-sensor #73 hungtask 探针。
	"blocked for more than",
	// soft lockup → ebpf-sensor #73 softlockup 探针（先于 kernel_oops 的
	// "BUG: unable to handle" 判定，避免 "BUG: soft lockup" 误入 oops）。
	"soft lockup",
	// OOM → ebpf-sensor OOM 探针（memory.oom）。
	"Out of memory",
	"invoked oom-killer",
}

// Excluded 判断该行是否落在既有事件源的覆盖边界内（是则跳过规则匹配）。
func Excluded(text string) bool {
	for _, p := range excludedPatterns {
		if strings.Contains(text, p) {
			return true
		}
	}
	return false
}

// Rule 是编译后的单条规则。
type Rule struct {
	Name     string
	Pattern  string
	Severity string
	re       *regexp.Regexp
}

// Match 判断该行是否命中本规则。
func (r *Rule) Match(text string) bool {
	return r.re != nil && r.re.MatchString(text)
}

// Compile 编译规则集：name/pattern 为空、severity 非法、坏正则的条目产出
// 结构化错误（逐条独立，坏规则不打断其余；错误由调用方记日志/计数）。
func Compile(specs []Spec) ([]Rule, []error) {
	var rulesOut []Rule
	var errs []error
	for _, s := range specs {
		if s.Name == "" || s.Pattern == "" {
			errs = append(errs, fmt.Errorf("规则 name/pattern 不能为空: %+v", s))
			continue
		}
		sev := s.Severity
		if sev == "" {
			sev = SeverityWarn
		}
		if sev != SeverityWarn && sev != SeverityCritical {
			errs = append(errs, fmt.Errorf("规则 %s severity 需为 warn/critical，got %q", s.Name, sev))
			continue
		}
		re, err := regexp.Compile(s.Pattern)
		if err != nil {
			errs = append(errs, fmt.Errorf("规则 %s 正则编译失败: %w", s.Name, err))
			continue
		}
		rulesOut = append(rulesOut, Rule{Name: s.Name, Pattern: s.Pattern, Severity: sev, re: re})
	}
	return rulesOut, errs
}

// Engine 是规则匹配引擎（持编译后规则集；只读，并发安全）。
type Engine struct {
	rules []Rule
}

// NewEngine 用编译好的规则集构造引擎。
func NewEngine(rules []Rule) *Engine {
	return &Engine{rules: rules}
}

// Len 返回启用规则数。
func (e *Engine) Len() int { return len(e.rules) }

// Rules 返回启用规则列表（只读视图；调用方不得修改）。
func (e *Engine) Rules() []Rule { return e.rules }

// MatchRules 返回命中该行的规则（多规则可同时命中；排除名单见 Excluded，
// 由调用方先行判定）。
func (e *Engine) MatchRules(text string) []Rule {
	if e == nil {
		return nil
	}
	var hits []Rule
	for _, r := range e.rules {
		if r.Match(text) {
			hits = append(hits, r)
		}
	}
	return hits
}

// Dedup 是每规则冷却去重器（每规则每窗口只发第一条命中；窗口内其余命中
// 计入 suppressed，作为限速保护——日志风暴不撑爆事件/队列）。
type Dedup struct {
	cooldown time.Duration
	last     map[string]time.Time
	suppress map[string]int64
}

// NewDedup 构造冷却去重器（cooldown<=0 视为永久去重——同一规则整进程只发
// 一次；不支持负语义）。
func NewDedup(cooldown time.Duration) *Dedup {
	if cooldown <= 0 {
		cooldown = time.Duration(1<<62 - 1)
	}
	return &Dedup{
		cooldown: cooldown,
		last:     map[string]time.Time{},
		suppress: map[string]int64{},
	}
}

// Allow 判定该规则此刻是否允许发射：允许则记录发射时刻并返回 true；
// 冷却窗口内返回 false 并累计 suppressed 计数。
func (d *Dedup) Allow(rule string, now time.Time) bool {
	if last, ok := d.last[rule]; ok && now.Sub(last) < d.cooldown {
		d.suppress[rule]++
		return false
	}
	d.last[rule] = now
	return true
}

// Suppressed 返回该规则被冷却抑制的累计命中数。
func (d *Dedup) Suppressed(rule string) int64 {
	return d.suppress[rule]
}

// SuppressedTotal 返回全部规则被抑制的累计命中数。
func (d *Dedup) SuppressedTotal() int64 {
	var total int64
	for _, n := range d.suppress {
		total += n
	}
	return total
}
