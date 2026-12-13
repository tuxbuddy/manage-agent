package sdk

import (
	"fmt"
	"time"
)

// SDK 版本化与能力协商（manage-agent#6）。
//
// 插件与宿主（manage-agent）之间的数据通道协议原本没有版本概念：宿主升级
// 后旧插件行为不确定，插件能做什么（能力、风险级别、是否需要审批）也没有
// 机器可读声明。本文件定义双方共用的同一份契约模型：
//   - SDKVersion：SDK 协议版本号，握手时由客户端声明；
//   - MinSupportedSDKVersion / MaxSupportedSDKVersion：agent 侧支持的版本
//     范围，握手应答回传给客户端；
//   - Capabilities：插件能力声明（risk_level / approval_required /
//     requirements / supports），插件 manifest 与握手载荷共用同一份结构；
//   - HandshakeRequest / HandshakeResponse：握手载荷（JSON）。
//
// 兼容性（双向）：
//   - 旧 SDK（无握手字段/不发握手帧）连新 agent：按缺省 legacy 版本（0）
//     登记，数据帧格式不变，保持兼容（absent-field default）；
//   - 新 SDK 连旧 agent：握手帧会被旧 agent 当作普通数据帧转发（无应答），
//     客户端等待应答超时后按 legacy 模式放行，推送行为与旧 SDK 一致。
const (
	// SDKVersion 是当前 SDK 协议版本。数据帧格式变更、握手语义变更时递增。
	// 历史上协议只有「64 字节插件名 + 4 字节长度 + 数据」一帧格式且无协商，
	// 该形态定义为 legacy（版本 0）；本常量自首个握手协议起计数。
	SDKVersion = 1

	// MinSupportedSDKVersion 是 agent 侧支持的最低 SDK 协议版本。
	// 低于该版本的握手会被 agent 结构化拒绝（明确拒绝而不是尽力而为）。
	MinSupportedSDKVersion = 1
	// MaxSupportedSDKVersion 是 agent 侧支持的最高 SDK 协议版本。
	// 高于该版本的握手同样被结构化拒绝：agent 不清楚新版本的帧语义，
	// 放行会造成不确定行为。
	MaxSupportedSDKVersion = 1
)

// HandshakeMarker 是握手帧占用的保留插件名：握手帧与数据帧共用同一帧格式
//（64 字节名字 + 4 字节大端长度 + 数据），名字字段固定为该标记，载荷是
// HandshakeRequest / HandshakeResponse 的 JSON。旧 agent 不认识该标记，
// 会把它当普通数据帧转发——客户端据此以「应答超时」识别旧 agent。
const HandshakeMarker = "__sdk_handshake__"

// IsSDKVersionSupported 报告 v 是否落在 agent 支持的 SDK 协议版本范围内。
func IsSDKVersionSupported(v int) bool {
	return v >= MinSupportedSDKVersion && v <= MaxSupportedSDKVersion
}

// 插件能力风险级别（issue #6 的 capability.risk_level）。取值是控制面
// 契约的一部分，只增不改。
const (
	RiskLevelLow    = "low"
	RiskLevelMedium = "medium"
	RiskLevelHigh   = "high"
)

// IsValidRiskLevel 报告 level 是否为已知的风险级别。空串表示未声明，
// 由调用方决定是否放行。
func IsValidRiskLevel(level string) bool {
	switch level {
	case "", RiskLevelLow, RiskLevelMedium, RiskLevelHigh:
		return true
	}
	return false
}

// Requirements 是插件运行的前置条件声明。
type Requirements struct {
	// OS 是目标操作系统（如 linux）；空 = 不限。
	OS string `json:"os,omitempty" yaml:"os,omitempty" toml:"os,omitempty"`
	// Privileges 是需要的特权能力（如 CAP_KILL / CAP_SYS_ADMIN）。
	Privileges []string `json:"privileges,omitempty" yaml:"privileges,omitempty" toml:"privileges,omitempty"`
	// KernelFeatures 是依赖的内核特性（如 BPF、cgroup_v2）；宿主据此做
	// 能力探测，缺能力的环境显式降级/跳过，而不是运行到一半失败。
	KernelFeatures []string `json:"kernel_features,omitempty" yaml:"kernel_features,omitempty" toml:"kernel_features,omitempty"`
}

// Supports 是插件对安全语义的声明（issue #6 capability.supports）。
type Supports struct {
	// DryRun 表示动作支持试运行（不产生真实副作用）。
	DryRun bool `json:"dry_run,omitempty" yaml:"dry_run,omitempty" toml:"dry_run,omitempty"`
	// Idempotency 表示动作幂等，重放不产生重复副作用。
	Idempotency bool `json:"idempotency,omitempty" yaml:"idempotency,omitempty" toml:"idempotency,omitempty"`
	// Verification 表示动作执行后提供可校验的结果。
	Verification bool `json:"verification,omitempty" yaml:"verification,omitempty" toml:"verification,omitempty"`
}

// Capabilities 是插件能力声明（issue #6）。同一份结构被三处共用：
// 插件 manifest（yaml）、SDK 握手载荷（json）、控制面插件清单（json），
// 保证「插件能做什么」只有一份机器可读的口径。
type Capabilities struct {
	// Name 是能力名（如 linux.process.signal）。
	Name string `json:"name,omitempty" yaml:"name,omitempty" toml:"name,omitempty"`
	// Version 是能力版本（如 v1）。
	Version string `json:"version,omitempty" yaml:"version,omitempty" toml:"version,omitempty"`
	// Provider 是能力提供方（如 system-monitor）。
	Provider string `json:"provider,omitempty" yaml:"provider,omitempty" toml:"provider,omitempty"`
	// RiskLevel 是风险级别：low / medium / high（RiskLevel* 常量）。
	RiskLevel string `json:"risk_level,omitempty" yaml:"risk_level,omitempty" toml:"risk_level,omitempty"`
	// ReadOnly 表示插件是否只读（纯采集类插件应为 true）。
	ReadOnly bool `json:"read_only,omitempty" yaml:"read_only,omitempty" toml:"read_only,omitempty"`
	// ApprovalRequired 表示动作执行前是否需要审批。节点本地策略与控制面
	// 策略都必须放行才可执行（节点本地策略优先）。
	ApprovalRequired bool `json:"approval_required,omitempty" yaml:"approval_required,omitempty" toml:"approval_required,omitempty"`
	// Requirements 是运行前置条件。
	Requirements Requirements `json:"requirements,omitempty" yaml:"requirements,omitempty" toml:"requirements,omitempty"`
	// Supports 是安全语义声明。
	Supports Supports `json:"supports,omitempty" yaml:"supports,omitempty" toml:"supports,omitempty"`
}

// HandshakeRequest 是客户端 → agent 的握手载荷（JSON）。
type HandshakeRequest struct {
	// SDKVersion 是客户端实现的 SDK 协议版本。
	SDKVersion int `json:"sdk_version"`
	// Plugin 是插件名（帧名字段之外的冗余声明，便于 agent 登记）。
	Plugin string `json:"plugin,omitempty"`
	// PluginVersion 是插件自身版本（如 1.2.0）。
	PluginVersion string `json:"plugin_version,omitempty"`
	// Capabilities 是插件能力声明；manifest 里有更完整的口径，此处是
	// 运行时实连声明（可选）。
	Capabilities *Capabilities `json:"capabilities,omitempty"`
}

// HandshakeResponse 是 agent → 客户端的握手应答（JSON）。
type HandshakeResponse struct {
	// OK 表示版本兼容，连接可用；false 时连接会被 agent 关闭。
	OK bool `json:"ok"`
	// NegotiatedVersion 是协商生效的协议版本（OK=true 时有值）。
	NegotiatedVersion int `json:"negotiated_version,omitempty"`
	// MinSupported / MaxSupported 是 agent 支持的版本范围（供客户端诊断）。
	MinSupported int `json:"min_supported,omitempty"`
	MaxSupported int `json:"max_supported,omitempty"`
	// Reason 是拒绝原因（OK=false 时有值）。
	Reason string `json:"reason,omitempty"`
}

// Registration 是 agent 侧记录的一台插件的握手登记快照：manifest 之外
// 的「实连」信息，供插件清单/状态上报合并（控制面据此发现声明与实连
// 不一致的插件）。SDKVersion==0 表示旧版 SDK（连接上无握手帧，缺省兼容）。
type Registration struct {
	Plugin            string       `json:"plugin"`
	SDKVersion        int          `json:"sdk_version"`
	PluginVersion     string       `json:"plugin_version,omitempty"`
	NegotiatedVersion int          `json:"negotiated_version,omitempty"`
	Capabilities      *Capabilities `json:"capabilities,omitempty"`
	At                time.Time    `json:"at"`
}

// IncompatibleSDKError 是握手被 agent 结构化拒绝时返回的错误：调用方应
// 停止推送并上报，而不是按旧格式尽力而为（版本不兼容时帧语义已不可靠）。
type IncompatibleSDKError struct {
	// SDKVersion 是客户端声明的协议版本。
	SDKVersion int
	// ServerMin / ServerMax 是 agent 应答的支持范围。
	ServerMin, ServerMax int
	// Reason 是 agent 给出的拒绝原因。
	Reason string
}

// Error 实现 error 接口，输出包含双方版本范围的可诊断文本。
func (e *IncompatibleSDKError) Error() string {
	return fmt.Sprintf(
		"sdk handshake rejected: sdk_version %d is not supported by agent (supported range [%d,%d]): %s",
		e.SDKVersion, e.ServerMin, e.ServerMax, e.Reason)
}

// handshakeAckTimeout 是客户端等待握手应答的窗口。旧 agent 不应答握手帧，
// 该窗口过后客户端按 legacy 模式放行（数据帧格式不变）。抽成变量便于
// 单测注入短超时。
var handshakeAckTimeout = time.Second

// maxHandshakeAckLen 是握手应答载荷的长度上限。超出视为不是合法应答
// （旧 agent 不会应答；新 agent 的应答是固定小 JSON），按 legacy 放行。
const maxHandshakeAckLen = 4 * 1024
