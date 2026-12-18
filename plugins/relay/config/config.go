// Package config 是中继插件/独立二进制的配置模型（通用多跳中继，r31）。
//
// 配置来源有两种形态：
//   - 独立运行：YAML 根节点直接是节点配置（node_id/listen/links/...）；
//   - agent daemon 插件：配置文件就是 <plugins_conf_dir>/relay.yaml（插件清单），
//     节点配置放在顶层 relay: 段下，插件清单其它字段由 agent 消费。
//
// enabled 默认 false（双层开关的外层）：关闭时不监听任何端口、不发起任何
// 出站拨号，进程静默等待信号退出。
package config

import (
	"fmt"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// 链路 dial 方向取值。
const (
	// DialSelf 本节点出站 dial 对端地址（默认；下游 / 隔离区节点用，穿 NAT）。
	DialSelf = "self"
	// DialPeer 由对端 dial 本节点（本节点只需 listen，正向可达场景）。
	DialPeer = "peer"
)

// 缺省限额。
const (
	DefaultMaxStreams    = 1024
	DefaultHopLimit      = 16
	DefaultOpenTimeoutMs = 5000
	// DefaultTelemetryPushInterval 是运行态指标上报默认周期（仅 telemetry.enabled=true 生效）。
	DefaultTelemetryPushInterval = "60s"
)

// ACLRule 是一条访问控制规则：source_prefix 匹配 OPEN origin，
// target_prefix 匹配 target，Services 为空表示任意服务；action 取 allow/deny，
// deny 优先；Enabled 缺省 true（显式 false 可临时停用）。
type ACLRule struct {
	SourcePrefix string   `yaml:"source_prefix" json:"source_prefix"`
	TargetPrefix string   `yaml:"target_prefix" json:"target_prefix"`
	Services     []string `yaml:"services,omitempty" json:"services,omitempty"`
	Action       string   `yaml:"action" json:"action"`
	Enabled      *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// IsEnabled 返回规则是否启用（缺省启用）。
func (r ACLRule) IsEnabled() bool { return r.Enabled == nil || *r.Enabled }

// ACLConfig 是访问控制配置；Enabled=false 时不做任何裁决（r32 行为）。
type ACLConfig struct {
	Enabled bool      `yaml:"enabled" json:"enabled"`
	Rules   []ACLRule `yaml:"rules,omitempty" json:"rules,omitempty"`
}

// AuditConfig 是 OPEN 审计采集/上报开关（默认关闭）。
type AuditConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
}

// HAConfig 是双上游主备配置（manage-agent#104）。
// 默认关闭：关闭时保持 peer_id 不得重复的既有校验与单链路行为。
// Failback 默认 false：主链路恢复后不自动回切，避免抖动。
type HAConfig struct {
	Enabled  bool `yaml:"enabled" json:"enabled"`
	Failback bool `yaml:"failback" json:"failback"`
}

// E2EConfig 是端到端内层加密总开关与内层 TLS 证书配置（manage-agent#103）。
// 默认关闭：关闭时不加载内层证书、不做任何内层握手。
type E2EConfig struct {
	Enabled bool         `yaml:"enabled" json:"enabled"`
	TLS     E2ETLSConfig `yaml:"tls" json:"tls"`
}

// E2ETLSConfig 是内层 TLS 1.3 证书配置：ca_file 信任对端、cert_file/key_file
// 供本节点出示（A 作为客户端证书、D 作为服务端证书），server_name 是 A 校验
// D 证书使用的名称（必须与 D 内层证书 SAN 一致）。
type E2ETLSConfig struct {
	CAFile     string `yaml:"ca_file" json:"ca_file"`
	CertFile   string `yaml:"cert_file" json:"cert_file"`
	KeyFile    string `yaml:"key_file" json:"key_file"`
	ServerName string `yaml:"server_name" json:"server_name"`
}

// Config 是一个中继节点的全部配置。
type Config struct {
	// Enabled 是节点总开关，默认 false：关闭时零监听、零出站。
	Enabled bool `yaml:"enabled" json:"enabled"`
	// NodeID 是层级前缀（如 /dc1/zone-b/relay-c）；前缀关系决定父子与路由。
	NodeID string `yaml:"node_id" json:"node_id"`
	// Listen 是接受对端（父/子）隧道的监听地址（host:port）；空 = 不监听。
	Listen string `yaml:"listen" json:"listen"`
	// Links 是本节点主动发起的链路（dial: self，默认）或声明由对端发起的链路。
	Links []Link `yaml:"links" json:"links"`
	// TLS 是逐跳 mTLS 配置；三项都配置才启用 TLS（否则明文并告警）。
	TLS TLSConfig `yaml:"tls" json:"tls"`
	// ACL 是访问控制配置（manage-service#82，默认关闭）。
	ACL ACLConfig `yaml:"acl" json:"acl"`
	// Audit 是 OPEN 审计上报开关（默认关闭）。
	Audit AuditConfig `yaml:"audit" json:"audit"`
	// HA 是双上游主备配置（manage-agent#104，默认关闭）。
	HA HAConfig `yaml:"ha" json:"ha"`
	// E2E 是 A↔D 端到端内层加密配置（默认关闭；关闭时零证书加载零额外握手）。
	E2E E2EConfig `yaml:"e2e" json:"e2e"`
	// Expose 是本节点作为端点的服务白名单（服务名 → 本地地址 + 来源 ACL）。
	Expose []Expose `yaml:"expose" json:"expose"`
	// Ingress 是本节点作为入口的本地端口转发（本地监听 → target/service）。
	Ingress []Ingress `yaml:"ingress" json:"ingress"`
	// Limits 是限额与超时。
	Limits Limits `yaml:"limits" json:"limits"`
	// Telemetry 是运行态指标上报开关与周期（默认关：关闭时零 SDK 握手/零序列/零额外 goroutine）。
	Telemetry Telemetry `yaml:"telemetry" json:"telemetry"`
}

// Telemetry 是中继运行态指标上报配置（relay.* 指标经插件 SDK 指标通道推送）。
type Telemetry struct {
	// Enabled 默认 false；关闭时不初始化 SDK 推送、不建 ticker、不产序列。
	Enabled bool `yaml:"enabled" json:"enabled"`
	// PushInterval 是上报周期（Go duration 字符串，默认 60s，仅 enabled=true 时校验/生效）。
	PushInterval string `yaml:"push_interval" json:"push_interval"`
}

// Link 描述一条到对端节点的隧道链路。
type Link struct {
	// PeerID 是对端节点前缀（用于握手校验，留空则按前缀关系自动判定）。
	PeerID string `yaml:"peer_id" json:"peer_id"`
	// Addr 是 dial 目标地址（dial=self 时必填）。
	Addr string `yaml:"addr" json:"addr"`
	// Dial 为 self（默认，本节点出站连对端）或 peer（对端连本节点）。
	Dial string `yaml:"dial" json:"dial"`
	// Priority 是同一 peer_id 多条链路时的优先级（0 最高，默认 0；需 ha.enabled=true）。
	Priority int `yaml:"priority,omitempty" json:"priority,omitempty"`
}

// TLSConfig 是逐跳 mTLS 的证书路径配置。
type TLSConfig struct {
	CAFile     string `yaml:"ca_file" json:"ca_file"`
	CertFile   string `yaml:"cert_file" json:"cert_file"`
	KeyFile    string `yaml:"key_file" json:"key_file"`
	ServerName string `yaml:"server_name" json:"server_name"`
	// VerifyIdentity 开启后握手强制校验对端证书身份（SAN URI relay://<node_id>
	// 或 CN relay:<node_id>）与 Hello/HelloAck 声称的 node_id 一致；默认 false
	// 保持 r32 仅 CA 校验行为（manage-service#81）。
	VerifyIdentity bool `yaml:"verify_identity" json:"verify_identity"`
	// CRLFile 是 PEM 格式 CRL 文件路径；配置后每次握手按文件 mtime 重载并校验
	// 对端证书序列号未吊销（文件缺失/非法/过期 fail-closed）。
	CRLFile string `yaml:"crl_file" json:"crl_file"`
}

// EnabledForUse 报告是否三项证书均配置（启用 mTLS）。
func (t TLSConfig) EnabledForUse() bool {
	return strings.TrimSpace(t.CAFile) != "" || strings.TrimSpace(t.CertFile) != "" ||
		strings.TrimSpace(t.KeyFile) != ""
}

// Expose 是端点暴露的一个本地服务。
type Expose struct {
	Name      string   `yaml:"name" json:"name"`
	Addr      string   `yaml:"addr" json:"addr"`
	AllowFrom []string `yaml:"allow_from" json:"allow_from"`
	// E2E 为 true 时该服务要求端到端内层加密；与入口 ingress.e2e 必须一致，
	// 不一致默认拒绝（manage-agent#103）。
	E2E bool `yaml:"e2e,omitempty" json:"e2e,omitempty"`
}

// Ingress 是入口本地端口转发项。
type Ingress struct {
	Listen  string `yaml:"listen" json:"listen"`
	Target  string `yaml:"target" json:"target"`
	Service string `yaml:"service" json:"service"`
	// E2E 为 true 时该入口转发使用 A↔D 内层加密（需 e2e.enabled=true）。
	E2E bool `yaml:"e2e,omitempty" json:"e2e,omitempty"`
}

// Limits 是节点级限额。
type Limits struct {
	// MaxStreams 是单节点并发 stream 上限（<=0 取 DefaultMaxStreams）。
	MaxStreams int `yaml:"max_streams" json:"max_streams"`
	// HopLimit 是入口发起请求时的最大跳数（<=0 取 DefaultHopLimit）。
	HopLimit int `yaml:"hop_limit" json:"hop_limit"`
	// OpenTimeoutMs 是 OPEN 建立/握手/本地拨号的超时毫秒（<=0 取 DefaultOpenTimeoutMs）。
	OpenTimeoutMs int `yaml:"open_timeout_ms" json:"open_timeout_ms"`
	// BandwidthMbps 是节点级总带宽上限（Mbps，0=不限，manage-agent#105）。
	// 开启后所有 pipe copy 路径共享同一令牌桶，默认 0 时零令牌桶/零额外开销。
	BandwidthMbps float64 `yaml:"bandwidth_mbps" json:"bandwidth_mbps"`
	// IdleTimeoutMs 是单代理 stream 空闲超时毫秒（0=关闭，manage-agent#105）。
	// 读写活动刷新计时，超时关闭 stream 并记日志/指标；不影响 yamux keepalive。
	IdleTimeoutMs int `yaml:"idle_timeout_ms" json:"idle_timeout_ms"`
}

// File 是 agent 插件清单的探测结构：顶层 relay: 段存在即按插件清单形态读取。
type fileDoc struct {
	Relay *Config `yaml:"relay"`
}

// LoadFile 从 path 加载配置：自动识别「插件清单形态（顶层 relay: 段）」与
// 「独立节点配置形态（根节点即节点配置）」。
func LoadFile(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse 解析配置字节（形态识别同 LoadFile），补齐缺省值并校验。
func Parse(raw []byte) (*Config, error) {
	var doc fileDoc
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse relay config: %w", err)
	}
	var cfg *Config
	if doc.Relay != nil {
		cfg = doc.Relay
	} else {
		cfg = &Config{}
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse relay config: %w", err)
		}
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ApplyDefaults 补齐限额缺省值（只在启用时对限额补缺省；关闭时保持零值，
// 与既有默认关开关约定一致——关闭零开销）。
func (c *Config) ApplyDefaults() {
	if !c.Enabled {
		return
	}
	if c.Limits.MaxStreams <= 0 {
		c.Limits.MaxStreams = DefaultMaxStreams
	}
	if c.Limits.HopLimit <= 0 {
		c.Limits.HopLimit = DefaultHopLimit
	}
	if c.Limits.OpenTimeoutMs <= 0 {
		c.Limits.OpenTimeoutMs = DefaultOpenTimeoutMs
	}
	for i := range c.Links {
		if strings.TrimSpace(c.Links[i].Dial) == "" {
			c.Links[i].Dial = DialSelf
		}
	}
	if c.Telemetry.Enabled && strings.TrimSpace(c.Telemetry.PushInterval) == "" {
		c.Telemetry.PushInterval = DefaultTelemetryPushInterval
	}
}

// Validate 校验配置。enabled=false 时只做形态校验（允许空 node_id），
// 避免关闭状态下的半成品配置阻塞进程启动。
func (c *Config) Validate() error {
	if !c.Enabled {
		return nil
	}
	if err := ValidatePrefix(c.NodeID); err != nil {
		return fmt.Errorf("node_id: %w", err)
	}
	if c.Listen != "" {
		if err := validateHostPort(c.Listen); err != nil {
			return fmt.Errorf("listen: %w", err)
		}
	}
	if c.Limits.MaxStreams <= 0 || c.Limits.HopLimit <= 0 || c.Limits.OpenTimeoutMs <= 0 {
		return fmt.Errorf("limits: max_streams/hop_limit/open_timeout_ms must be positive")
	}
	if c.Limits.HopLimit > 64 {
		return fmt.Errorf("limits.hop_limit must be <= 64")
	}
	if math.IsNaN(c.Limits.BandwidthMbps) || math.IsInf(c.Limits.BandwidthMbps, 0) || c.Limits.BandwidthMbps < 0 {
		return fmt.Errorf("limits.bandwidth_mbps must be a finite number >= 0")
	}
	if c.Limits.IdleTimeoutMs < 0 {
		return fmt.Errorf("limits.idle_timeout_ms must be >= 0")
	}
	type seenLink struct {
		dial       string
		priorities map[int]bool
	}
	seenLinks := map[string]*seenLink{}
	for i, link := range c.Links {
		if err := ValidatePrefix(link.PeerID); err != nil {
			return fmt.Errorf("links[%d].peer_id: %w", i, err)
		}
		peerID := strings.TrimSpace(link.PeerID)
		if peerID == c.NodeID {
			return fmt.Errorf("links[%d].peer_id must differ from node_id", i)
		}
		if !isPrefix(peerID, c.NodeID) && !isPrefix(c.NodeID, peerID) {
			return fmt.Errorf("links[%d].peer_id %q must be an ancestor or descendant of node_id %q", i, peerID, c.NodeID)
		}
		if link.Priority < 0 {
			return fmt.Errorf("links[%d].priority must be >= 0", i)
		}
		switch link.Dial {
		case DialSelf:
			if strings.TrimSpace(link.Addr) == "" {
				return fmt.Errorf("links[%d]: addr is required when dial=self", i)
			}
			if err := validateHostPort(link.Addr); err != nil {
				return fmt.Errorf("links[%d].addr: %w", i, err)
			}
		case DialPeer:
			if link.Addr != "" {
				if err := validateHostPort(link.Addr); err != nil {
					return fmt.Errorf("links[%d].addr: %w", i, err)
				}
			}
		default:
			return fmt.Errorf("links[%d].dial must be self or peer", i)
		}
		if prev, ok := seenLinks[peerID]; ok {
			if !c.HA.Enabled {
				return fmt.Errorf("links[%d]: duplicate peer_id %q (requires ha.enabled=true)", i, peerID)
			}
			if !isStrictAncestor(peerID, c.NodeID) {
				return fmt.Errorf("links[%d]: duplicate peer_id %q only allowed for upstream parent", i, peerID)
			}
			if prev.dial != DialSelf || link.Dial != DialSelf {
				return fmt.Errorf("links[%d]: duplicate peer_id %q requires dial=self", i, peerID)
			}
			if prev.priorities[link.Priority] {
				return fmt.Errorf("links[%d]: duplicate peer_id %q with same priority %d", i, peerID, link.Priority)
			}
			prev.priorities[link.Priority] = true
			continue
		}
		seenLinks[peerID] = &seenLink{dial: link.Dial, priorities: map[int]bool{link.Priority: true}}
	}
	// 至少要有一种工作方式：监听（接子节点）或入口转发或出站链路。
	if len(c.Links) == 0 && len(c.Ingress) == 0 && len(c.Expose) == 0 {
		return fmt.Errorf("relay has no links, ingress or expose configured")
	}
	seen := map[string]bool{}
	for i, e := range c.Expose {
		e.Name = strings.TrimSpace(e.Name)
		if e.Name == "" {
			return fmt.Errorf("expose[%d].name is required", i)
		}
		if seen[e.Name] {
			return fmt.Errorf("expose[%d]: duplicate service %q", i, e.Name)
		}
		seen[e.Name] = true
		if err := validateHostPort(e.Addr); err != nil {
			return fmt.Errorf("expose[%d].addr: %w", i, err)
		}
		for j, allowed := range e.AllowFrom {
			if err := ValidatePrefix(allowed); err != nil {
				return fmt.Errorf("expose[%d].allow_from[%d]: %w", i, j, err)
			}
		}
	}
	seenListen := map[string]bool{}
	for i, in := range c.Ingress {
		if err := validateHostPort(in.Listen); err != nil {
			return fmt.Errorf("ingress[%d].listen: %w", i, err)
		}
		if seenListen[in.Listen] {
			return fmt.Errorf("ingress[%d]: duplicate listen %q", i, in.Listen)
		}
		seenListen[in.Listen] = true
		if err := ValidatePrefix(in.Target); err != nil {
			return fmt.Errorf("ingress[%d].target: %w", i, err)
		}
		if strings.TrimSpace(in.Service) == "" {
			return fmt.Errorf("ingress[%d].service is required", i)
		}
	}
	if err := validateE2E(c); err != nil {
		return err
	}
	tls := c.TLS
	set := []string{strings.TrimSpace(tls.CAFile), strings.TrimSpace(tls.CertFile), strings.TrimSpace(tls.KeyFile)}
	count := 0
	for _, item := range set {
		if item != "" {
			count++
		}
	}
	if count != 0 && count != 3 {
		return fmt.Errorf("tls: ca_file, cert_file and key_file must all be set (mTLS)")
	}
	if tls.VerifyIdentity && count != 3 {
		return fmt.Errorf("tls.verify_identity requires tls.ca_file, cert_file and key_file (mTLS)")
	}
	if strings.TrimSpace(tls.CRLFile) != "" && count != 3 {
		return fmt.Errorf("tls.crl_file requires tls.ca_file, cert_file and key_file (mTLS)")
	}
	if count == 3 {
		for name, path := range map[string]string{"ca_file": tls.CAFile, "cert_file": tls.CertFile, "key_file": tls.KeyFile} {
			if _, err := os.Stat(path); err != nil {
				return fmt.Errorf("tls.%s: %w", name, err)
			}
		}
	}
	if strings.TrimSpace(tls.CRLFile) != "" {
		if _, err := os.Stat(strings.TrimSpace(tls.CRLFile)); err != nil {
			return fmt.Errorf("tls.crl_file: %w", err)
		}
	}
	if c.Telemetry.Enabled {
		d, err := time.ParseDuration(strings.TrimSpace(c.Telemetry.PushInterval))
		if err != nil || d <= 0 {
			return fmt.Errorf("telemetry.push_interval: must be a positive duration (e.g. 60s)")
		}
	}
	for i, rule := range c.ACL.Rules {
		if err := ValidatePrefix(rule.SourcePrefix); err != nil {
			return fmt.Errorf("acl.rules[%d].source_prefix: %w", i, err)
		}
		if err := ValidatePrefix(rule.TargetPrefix); err != nil {
			return fmt.Errorf("acl.rules[%d].target_prefix: %w", i, err)
		}
		action := strings.ToLower(strings.TrimSpace(rule.Action))
		if action != "allow" && action != "deny" {
			return fmt.Errorf("acl.rules[%d].action must be allow or deny", i)
		}
		if len(rule.Services) > 32 {
			return fmt.Errorf("acl.rules[%d]: too many services (max 32)", i)
		}
		for j, svc := range rule.Services {
			svc = strings.TrimSpace(svc)
			if svc == "" {
				return fmt.Errorf("acl.rules[%d].services[%d] is empty", i, j)
			}
		}
	}
	return nil
}

// validateE2E 校验端到端加密配置：关闭时禁止条目级 e2e=true；开启时要求
// 内层 mTLS 证书与 server_name 齐全且证书文件存在（fail-closed，不静默降级）。
func validateE2E(c *Config) error {
	if !c.E2E.Enabled {
		for i, e := range c.Expose {
			if e.E2E {
				return fmt.Errorf("expose[%d].e2e requires e2e.enabled=true", i)
			}
		}
		for i, in := range c.Ingress {
			if in.E2E {
				return fmt.Errorf("ingress[%d].e2e requires e2e.enabled=true", i)
			}
		}
		return nil
	}
	tls := c.E2E.TLS
	set := []string{strings.TrimSpace(tls.CAFile), strings.TrimSpace(tls.CertFile), strings.TrimSpace(tls.KeyFile)}
	count := 0
	for _, item := range set {
		if item != "" {
			count++
		}
	}
	if count != 3 {
		return fmt.Errorf("e2e.tls: ca_file, cert_file and key_file must all be set")
	}
	if strings.TrimSpace(tls.ServerName) == "" {
		return fmt.Errorf("e2e.tls.server_name is required")
	}
	for name, path := range map[string]string{"ca_file": tls.CAFile, "cert_file": tls.CertFile, "key_file": tls.KeyFile} {
		if _, err := os.Stat(strings.TrimSpace(path)); err != nil {
			return fmt.Errorf("e2e.tls.%s: %w", name, err)
		}
	}
	return nil
}

// isPrefix 报告 parent 是否为 child 的祖先前缀（含相等）。
func isPrefix(parent, child string) bool {
	return parent == child || isStrictAncestor(parent, child)
}

// isStrictAncestor 报告 parent 是否为 child 的严格祖先前缀。
func isStrictAncestor(parent, child string) bool {
	if parent == "" || parent == child {
		return false
	}
	if parent == "/" {
		return len(child) > 0 && child[0] == '/'
	}
	return len(child) > len(parent) && child[:len(parent)] == parent && child[len(parent)] == '/'
}

// ValidatePrefix 校验层级前缀："/" 或 "/seg/seg..."，无空段、无尾斜杠，
// 字符限定 [A-Za-z0-9._-]。
func ValidatePrefix(prefix string) error {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return fmt.Errorf("prefix is required")
	}
	if prefix == "/" {
		return nil
	}
	if !strings.HasPrefix(prefix, "/") {
		return fmt.Errorf("prefix must start with /")
	}
	if strings.HasSuffix(prefix, "/") {
		return fmt.Errorf("prefix must not end with /")
	}
	if strings.Contains(prefix, "//") {
		return fmt.Errorf("prefix must not contain empty segment")
	}
	for _, seg := range strings.Split(prefix[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid segment %q", seg)
		}
		for _, r := range seg {
			if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') &&
				!(r >= '0' && r <= '9') && r != '.' && r != '_' && r != '-' {
				return fmt.Errorf("invalid character %q in segment %q", r, seg)
			}
		}
	}
	return nil
}

func validateHostPort(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return fmt.Errorf("address is required")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid host:port %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("port is required in %q", addr)
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 0 || portNum > 65535 {
		return fmt.Errorf("invalid port %q in %q", port, addr)
	}
	_ = host
	return nil
}
