// Package policy 实现节点本地策略引擎（manage-agent#29）。
//
// 控制面被攻破或配置错误时，节点不能照单全收任意命令。本包提供一道
// 进程内的裁决层：所有控制面下发的「会动本机」的动作（命令执行、脚本
// 运行、文件读写、升级/重启等）在真正执行前先过 Engine 的 Check* 方法，
// 不满足即拒绝，调用方以稳定的「DENIED_BY_LOCAL_POLICY」语义回执，
// 控制面据此区分「节点拒了」与「执行失败/超时」。
//
// 语义要点：
//   - enable=false：引擎完全不参与裁决（历史行为）；
//   - enable=true 且配置合法：黑名单优先于白名单，白名单非空时未命中即拒；
//   - enable=true 但配置非法（fail closed）：一律拒绝，绝不放行；
//   - Update 热更新时先校验，非法配置拒绝采纳并保留上一份合法配置。
//
// 线程安全：Check* 与 Update 可并发调用（读走原子指针，写整体替换）。
package policy

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// RejectionPrefix 是所有策略拒绝消息的稳定前缀。控制面与审计据此把
// 「节点拒绝」从 FAILED / CANCELED / TIMEOUT 中区分出来（issue #29）。
const RejectionPrefix = "DENIED_BY_LOCAL_POLICY"

// 拒绝原因码（稳定枚举，供控制面/审计机读）。
const (
	// ReasonCommandDenied：命令行命中 deny_commands 黑名单。
	ReasonCommandDenied = "command_denied_by_pattern"
	// ReasonCommandNotAllowed：命令行未命中非空 allow_commands 白名单。
	ReasonCommandNotAllowed = "command_not_in_allowlist"
	// ReasonActionDenied：动作名命中 deny_actions 黑名单。
	ReasonActionDenied = "action_denied"
	// ReasonTimeoutExceeded：请求的执行超时超过 max_timeout_sec。
	ReasonTimeoutExceeded = "timeout_exceeds_max"
	// ReasonPathRestricted：写入目标不在 restrict_paths 白名单前缀内。
	ReasonPathRestricted = "path_outside_restrict_paths"
	// ReasonPathDenied：读写目标命中 deny_paths 黑名单。
	ReasonPathDenied = "path_denied"
	// ReasonPolicyInvalid：策略配置本身非法，fail closed 拒绝一切。
	ReasonPolicyInvalid = "policy_invalid"
)

// Decision 是一次策略裁决结果。Allowed=false 时 Reason 是稳定原因码，
// Message() 给出可直接放进回执的完整拒绝消息。
type Decision struct {
	Allowed bool
	Reason  string
	Detail  string
}

// Message 返回人类可读且带稳定前缀的拒绝消息；Allowed 时返回空串。
func (d Decision) Message() string {
	if d.Allowed {
		return ""
	}
	return fmt.Sprintf("%s: %s: %s", RejectionPrefix, d.Reason, d.Detail)
}

// snapshot 是引擎当前生效的一份（已校验的）策略配置。
// valid=false 表示配置非法，处于 fail closed 状态。
type snapshot struct {
	cfg      config.PolicyConfig
	valid    bool
	invalid  string
	compiled compiledRules
}

// compiledRules 是预解析好的匹配结构，避免每条命令都重复清洗/去重。
type compiledRules struct {
	denyCmd    []string
	allowCmd   []string
	denyAction map[string]bool
	restrict   []string
	denyPath   []string
}

// Engine 是节点本地策略引擎。零值不可用，请用 New 构造。
// nil *Engine 的所有 Check* 都放行（未接线的调用点保持历史行为）。
type Engine struct {
	snap atomic.Pointer[snapshot]
	log  logx.Logger
}

// New 构造引擎并加载初始策略。初始配置非法时不 panic：引擎进入
// fail closed 状态（若 enable=true），并记录错误日志。
func New(cfg config.PolicyConfig, log logx.Logger) *Engine {
	if log == nil {
		log = logx.Nop()
	}
	e := &Engine{log: log}
	e.snap.Store(e.validate(cfg))
	if cfg.Enable {
		if s := e.snap.Load(); !s.valid {
			log.Error("node-local policy is INVALID; failing closed (all actions denied)",
				"reason", s.invalid)
		} else {
			log.Info("node-local policy loaded",
				"version", cfg.Version,
				"deny_commands", len(cfg.DenyCommands),
				"allow_commands", len(cfg.AllowCommands),
				"deny_actions", len(cfg.DenyActions),
				"max_timeout_sec", cfg.MaxTimeoutSec)
		}
	}
	return e
}

// Update 热更新策略（配置下发走 config.Push → Applier 热字段回调）。
//
// 新配置先整体校验：非法则拒绝采纳（返回 error，调用方据此把整次配置
// 下发判为 REJECTED 并回滚），当前生效策略保持不变。enable=false 的
// 配置即使列表里有坏条目也会被采纳——关着开关的策略不裁决，避免一份
// 坏配置把想关掉策略的运维锁死在外面。
func (e *Engine) Update(cfg config.PolicyConfig) error {
	if e == nil {
		return nil
	}
	next := e.validate(cfg)
	if cfg.Enable && !next.valid {
		e.log.Warn("policy update rejected; config invalid, keeping previous",
			"reason", next.invalid)
		return fmt.Errorf("invalid policy config: %s", next.invalid)
	}
	e.snap.Store(next)
	e.log.Info("node-local policy updated",
		"enabled", cfg.Enable,
		"version", cfg.Version)
	return nil
}

// Version 返回当前生效策略的版本号（观测用）。
func (e *Engine) Version() string {
	if e == nil {
		return ""
	}
	return e.snap.Load().cfg.Version
}

// Enabled 报告策略裁决是否开启。
func (e *Engine) Enabled() bool {
	if e == nil {
		return false
	}
	return e.snap.Load().cfg.Enable
}

// CheckCommand 裁决一条 shell 命令行（bash -c / sh -c 的实参原文）。
func (e *Engine) CheckCommand(commandLine string) Decision {
	if e == nil {
		return allow()
	}
	s := e.snap.Load()
	if !s.cfg.Enable {
		return allow()
	}
	if !s.valid {
		return deny(ReasonPolicyInvalid, s.invalid)
	}
	cmd := normalizeCommand(commandLine)
	if cmd == "" {
		return deny(ReasonCommandDenied, "empty command line")
	}
	for _, pattern := range s.compiled.denyCmd {
		if matchCommand(pattern, cmd) {
			return deny(ReasonCommandDenied,
				fmt.Sprintf("command line %q matches deny_commands pattern %q", cmd, pattern))
		}
	}
	if len(s.compiled.allowCmd) > 0 {
		matched := false
		for _, pattern := range s.compiled.allowCmd {
			if matchCommand(pattern, cmd) {
				matched = true
				break
			}
		}
		if !matched {
			return deny(ReasonCommandNotAllowed,
				fmt.Sprintf("command line %q matches none of %d allow_commands patterns", cmd, len(s.compiled.allowCmd)))
		}
	}
	return allow()
}

// CheckAction 裁决一个控制面动作名（upgrade / restart / config_push /
// command ...）。HTTP 命令通道按动作名 "command" 参与裁决。
func (e *Engine) CheckAction(action string) Decision {
	if e == nil {
		return allow()
	}
	s := e.snap.Load()
	if !s.cfg.Enable {
		return allow()
	}
	if !s.valid {
		return deny(ReasonPolicyInvalid, s.invalid)
	}
	if s.compiled.denyAction[strings.TrimSpace(action)] {
		return deny(ReasonActionDenied,
			fmt.Sprintf("action %q is listed in deny_actions", strings.TrimSpace(action)))
	}
	return allow()
}

// CheckTimeout 裁决控制面请求的执行超时。requested<=0（调用方会走各自
// 默认值）与未配置上限时放行。
func (e *Engine) CheckTimeout(requested time.Duration) Decision {
	if e == nil {
		return allow()
	}
	s := e.snap.Load()
	if !s.cfg.Enable {
		return allow()
	}
	if !s.valid {
		return deny(ReasonPolicyInvalid, s.invalid)
	}
	max := time.Duration(s.cfg.MaxTimeoutSec) * time.Second
	if s.cfg.MaxTimeoutSec <= 0 || requested <= 0 || requested <= max {
		return allow()
	}
	return deny(ReasonTimeoutExceeded,
		fmt.Sprintf("requested timeout %s exceeds policy max %s", requested, max))
}

// CheckPathWrite 裁决一次本地文件写入（config_push 落盘等）。
func (e *Engine) CheckPathWrite(target string) Decision {
	if e == nil {
		return allow()
	}
	s := e.snap.Load()
	if !s.cfg.Enable {
		return allow()
	}
	if !s.valid {
		return deny(ReasonPolicyInvalid, s.invalid)
	}
	if d := checkDenyPaths(s.compiled.denyPath, target); !d.Allowed {
		return d
	}
	if len(s.compiled.restrict) > 0 && !underAny(s.compiled.restrict, target) {
		return deny(ReasonPathRestricted,
			fmt.Sprintf("write target %q is outside restrict_paths %v", target, s.compiled.restrict))
	}
	return allow()
}

// CheckPathRead 裁决一次本地文件读取（config_fetch / file_pull 等）。
// 只应用 deny_paths 黑名单——读取不适用 restrict_paths 白名单。
func (e *Engine) CheckPathRead(target string) Decision {
	if e == nil {
		return allow()
	}
	s := e.snap.Load()
	if !s.cfg.Enable {
		return allow()
	}
	if !s.valid {
		return deny(ReasonPolicyInvalid, s.invalid)
	}
	return checkDenyPaths(s.compiled.denyPath, target)
}

// ---------------------------------------------------------------------------
// 内部实现
// ---------------------------------------------------------------------------

// validate 校验并编译一份策略配置。enable=false 时跳过条目级校验
// （开关关闭时不裁决，坏条目不应阻止配置生效）。
func (e *Engine) validate(cfg config.PolicyConfig) *snapshot {
	s := &snapshot{cfg: cfg, valid: true, compiled: compiledRules{
		denyAction: map[string]bool{},
	}}
	if !cfg.Enable {
		return s
	}
	if cfg.MaxTimeoutSec < 0 {
		s.valid, s.invalid = false, "max_timeout_sec must be >= 0"
		return s
	}
	for _, pattern := range cfg.DenyCommands {
		if err := validPattern(pattern); err != nil {
			s.valid, s.invalid = false, fmt.Sprintf("deny_commands: %v", err)
			return s
		}
		s.compiled.denyCmd = append(s.compiled.denyCmd, pattern)
	}
	for _, pattern := range cfg.AllowCommands {
		if err := validPattern(pattern); err != nil {
			s.valid, s.invalid = false, fmt.Sprintf("allow_commands: %v", err)
			return s
		}
		s.compiled.allowCmd = append(s.compiled.allowCmd, pattern)
	}
	for _, action := range cfg.DenyActions {
		action = strings.TrimSpace(action)
		if action == "" {
			s.valid, s.invalid = false, "deny_actions contains empty entry"
			return s
		}
		s.compiled.denyAction[action] = true
	}
	for _, p := range cfg.RestrictPaths {
		clean, err := validPathPrefix(p)
		if err != nil {
			s.valid, s.invalid = false, fmt.Sprintf("restrict_paths: %v", err)
			return s
		}
		s.compiled.restrict = append(s.compiled.restrict, clean)
	}
	for _, p := range cfg.DenyPaths {
		clean, err := validPathPrefix(p)
		if err != nil {
			s.valid, s.invalid = false, fmt.Sprintf("deny_paths: %v", err)
			return s
		}
		s.compiled.denyPath = append(s.compiled.denyPath, clean)
	}
	return s
}

// validPattern 校验一条命令匹配模式：非空，且若含 glob 元字符则必须
// 能编译成合法的整行 glob。
func validPattern(pattern string) error {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return fmt.Errorf("empty pattern")
	}
	if !strings.ContainsAny(pattern, "*?[") {
		return nil // 纯文本前缀模式，无语法可错
	}
	_, err := compileGlob(pattern)
	if err != nil {
		return fmt.Errorf("pattern %q: %w", pattern, err)
	}
	return nil
}

// compileGlob 把命令行 glob 编译为整行匹配的正则。与文件路径 glob 不同，
// 命令行不是路径：`*` 匹配任意字符（含空格与 /），`?` 匹配单个任意字符，
// `[...]` 保持字符类语义。编译失败（如未闭合的 `[class`）返回 error，
// 由 validate 判定为非法配置 → fail closed。
func compileGlob(pattern string) (*regexp.Regexp, error) {
	var sb strings.Builder
	sb.WriteString(`^(?s)`)
	runes := []rune(pattern)
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '*':
			sb.WriteString(`.*`)
		case '?':
			sb.WriteString(`.`)
		case '[':
			j := i + 1
			class := string(runes[i])
			closed := false
			for ; j < len(runes); j++ {
				class += string(runes[j])
				if runes[j] == ']' {
					closed = true
					break
				}
			}
			if !closed || len(class) <= 2 {
				return nil, fmt.Errorf("invalid character class %q", class)
			}
			// 字符类内容交给 regexp 校验（[!...] 转成 [^...]）。
			class = strings.Replace(class, "[!", "[^", 1)
			sb.WriteString(class)
			if _, err := regexp.Compile(class); err != nil {
				return nil, fmt.Errorf("invalid character class %q: %v", class, err)
			}
			i = j
		default:
			sb.WriteString(regexp.QuoteMeta(string(runes[i])))
		}
	}
	sb.WriteString(`$`)
	return regexp.Compile(sb.String())
}

// matchCommand 判断命令行是否命中一条模式：
//   - 含 glob 元字符：对整条命令行做 glob 匹配（"mkfs*" / "dd if=*"，
//     `*` 可跨空格与斜杠）；
//   - 纯文本：前缀匹配（"mkfs" 命中 "mkfs.ext4 /dev/sda"）或全等。
func matchCommand(pattern, commandLine string) bool {
	pattern = strings.TrimSpace(pattern)
	if strings.ContainsAny(pattern, "*?[") {
		re, err := compileGlob(pattern)
		if err != nil {
			// validate 已拦截非法模式；此处兜底视为不匹配。
			return false
		}
		return re.MatchString(commandLine)
	}
	return strings.HasPrefix(commandLine, pattern)
}

// validPathPrefix 校验并规范化一个路径前缀：必须绝对、原始路径不含 ".."
// 段（在 Clean 折叠之前检查，"/a/../.." 这种先出界再回来的写法同样拒绝）。
func validPathPrefix(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("empty path")
	}
	if !filepath.IsAbs(raw) {
		return "", fmt.Errorf("path %q must be absolute", raw)
	}
	for _, seg := range strings.Split(filepath.ToSlash(raw), "/") {
		if seg == ".." {
			return "", fmt.Errorf("path %q contains traversal", raw)
		}
	}
	return filepath.Clean(raw), nil
}

// underAny 判断 target 是否落在任一前缀之下（前缀本身或其子路径）。
func underAny(prefixes []string, target string) bool {
	for _, prefix := range prefixes {
		if underPrefix(prefix, target) {
			return true
		}
	}
	return false
}

// underPrefix 判断 target == prefix 或 target 位于 prefix 目录内。
func underPrefix(prefix, target string) bool {
	prefix = filepath.Clean(prefix)
	target = filepath.Clean(target)
	if prefix == "/" {
		return true
	}
	return target == prefix || strings.HasPrefix(target, prefix+string(filepath.Separator))
}

// checkDenyPaths 命中 deny_paths 即拒绝；否则放行。
func checkDenyPaths(denyPaths []string, target string) Decision {
	if underAny(denyPaths, target) {
		return deny(ReasonPathDenied,
			fmt.Sprintf("path %q is listed in deny_paths %v", target, denyPaths))
	}
	return allow()
}

// normalizeCommand 折叠连续空白，让 "rm  -rf  /" 与 "rm -rf /" 等价。
func normalizeCommand(commandLine string) string {
	return strings.Join(strings.Fields(commandLine), " ")
}

func allow() Decision { return Decision{Allowed: true} }

func deny(reason, detail string) Decision {
	return Decision{Allowed: false, Reason: reason, Detail: detail}
}
