package config

import (
	"errors"
	"fmt"

	ekitconfig "github.com/oekit/core/config"

	"github.com/tuxbuddy/manage-plugins/policy"
)

// Config 持有 agent 的配置项。
type Config struct {
	HeartbeatInterval int                `yaml:"heartbeat_interval_sec" json:"heartbeat_interval,omitempty"`
	DataDir           string             `yaml:"data_dir" json:"data_dir,omitempty"`
	CGroup            CGroupConfig       `yaml:"cgroup" json:"c_group"`
	Log               LogConfig          `yaml:"log" json:"log"`
	Fingerprint       FingerprintConfig  `yaml:"fingerprint" json:"fingerprint"`
	Taskrunner        TaskrunnerConfig   `yaml:"taskrunner" json:"taskrunner"`
	Policy            PolicyConfig       `yaml:"policy" json:"policy"`
	PluginsConfDir    string             `yaml:"plugins_conf_dir" json:"plugins_conf_dir,omitempty"`
	ControlPlane      ControlPlaneConfig `yaml:"control_plane" json:"control_plane"`
	SelfUpdate        SelfUpdateConfig   `yaml:"self_update" json:"self_update"`
	Metrics           MetricsConfig      `yaml:"metrics" json:"metrics"`
	Persistence       PersistenceConfig  `yaml:"persistence" json:"persistence"`
	Telemetry         TelemetryConfig    `yaml:"telemetry" json:"telemetry"`
	Edge              EdgeConfig         `yaml:"edge" json:"edge"`
	K8s               K8sConfig          `yaml:"k8s" json:"k8s"`
}

// TelemetryConfig 是遥测增强开关（manage-agent#81）。
type TelemetryConfig struct {
	// BPFStream 是常驻 daemon 插件 stdout 事件流接入控制面遥测管道的开关。
	// 默认关闭（enabled=false）：不接管插件 stdout、不启动读 goroutine、
	// 零增量 CPU/内存与上行流量。开启后仅对启用的常驻插件（mode: daemon
	// 或历史 timeout<0 常驻 cron）生效：bpf-event/v1 契约事件与
	// record=histogram 产物分别封装为 data_type=42/41，走 events 级遥测
	// 管道（队列 + 磁盘 spool 补发，原始 observed_at 不丢）；probe.status /
	// *.stats 等本地记录只转结构化日志与本地指标，不进控制面事件表。
	// 常驻探针事件是持续流量，会带来控制面写入与存储基数增长——按节点
	// 角色（核心业务节点开 / 边缘节点关）由运维显式决策。
	BPFStream BPFStreamConfig `yaml:"bpf_stream" json:"bpf_stream"`
}

// BPFStreamConfig 是常驻插件事件流开关。
type BPFStreamConfig struct {
	// Enabled 显式开启常驻插件事件流接入；缺省 false。
	Enabled bool `yaml:"enabled" json:"enabled"`
}

// K8sConfig 节点侧 K8s 元数据采集与上报（manage-service#40）：
//
//   - container.instance：本地 CRI socket 只读列举（无集群凭据）；
//   - k8s.node：可选 Node API 只读读取——凭据（Bearer token 文件）只在
//     节点侧读取，绝不回传控制面、绝不入库；server 缺省为空 = 未配置，
//     k8s.node 以结构化 unsupported 上报（不静默缺席）。
//
// 整体缺省开启（采集只读、无凭据、逐项降级）；node_api.server 缺省关闭。
type K8sConfig struct {
	// Enabled 总开关（缺省 true；显式 enabled: false 关闭整环）。
	Enabled bool `yaml:"enabled" json:"enabled"`
	// ReportIntervalSec 上报周期（缺省 300s；<30s 按 30s 兜底）。
	ReportIntervalSec int `yaml:"report_interval_sec" json:"report_interval_sec"`
	// CRISocket CRI socket 路径；空 = 自动探测常见路径（containerd/crio/k3s）。
	CRISocket string `yaml:"cri_socket" json:"cri_socket,omitempty"`
	// NodeAPI 可选 Node 对象读取（凭据文件引用，见 K8sNodeAPIConfig）。
	NodeAPI K8sNodeAPIConfig `yaml:"node_api" json:"node_api"`
}

// K8sNodeAPIConfig k8s.node 的可选只读 API 访问（凭据只在节点侧）：
// Server 为空 = 未配置（结构化 unsupported）；TokenFile 是 Bearer token
// 所在文件路径（典型：ServiceAccount token 挂载），凭据本身不进任何
// 上报负载与控制面存储。
type K8sNodeAPIConfig struct {
	// Server API 基址（如 https://127.0.0.1:6443 或 kubelet 端点）。
	Server string `yaml:"server" json:"server,omitempty"`
	// NodeName 目标节点名（空 = 系统 hostname）。
	NodeName string `yaml:"node_name" json:"node_name,omitempty"`
	// TokenFile Bearer token 凭据文件路径（节点侧只读）。
	TokenFile string `yaml:"token_file" json:"token_file,omitempty"`
	// CAFile 自定义 CA 证书（https 自签场景；空 = 系统根）。
	CAFile string `yaml:"ca_file" json:"ca_file,omitempty"`
}

// PersistenceConfig 集中声明节点侧本地持久化/排队机制的容量、保留期与
// 水位阈值（manage-agent#42）。三套机制此前各自为政：ReportSpool 无上限、
// PendingQueue 上限硬编码、telemetrySpool 的 256MB 散落在 control_plane 节。
// 本节是它们唯一的声明入口（与 #28 的声明式风格对齐），运行态观测见
// 心跳 persistence_stats 块与 manage_agent_persistence_* 指标。
//
// 原有三个机制的 retain_sec=0（缺省）不按时间淘汰，仅靠容量与补发
// 删除——保持三套机制的历史行为；>0 时超期条目在下一次写入/清扫时被清除
// 并计入 dropped_total。
type PersistenceConfig struct {
	// HostMetrics 是主机指标写前队列。保留期不超过服务端回执的 24 小时。
	HostMetrics HostMetricsConfig `yaml:"host_metrics" json:"host_metrics"`
	// ReportSpool 是任务结果磁盘 spool（taskrunner.ReportSpool）。
	ReportSpool ReportSpoolConfig `yaml:"report_spool" json:"report_spool"`
	// TelemetrySpool 是插件遥测磁盘 spool（httpreport.telemetrySpool）。
	TelemetrySpool TelemetrySpoolConfig `yaml:"telemetry_spool" json:"telemetry_spool"`
	// WatermarkPercent 是遥测 spool 用量水位告警阈值（%）；<=0 取 80
	// （httpreport TelemetrySpoolLimits 消费）。
	WatermarkPercent int `yaml:"watermark_percent" json:"watermark_percent"`
}

// HostMetricsConfig 只影响 HTTP 主机指标，不改变插件及任务的补发。
type HostMetricsConfig struct {
	// Disabled 显式退回原有的 10,000 条进程内缓存。
	Disabled bool `yaml:"disabled" json:"disabled"`
	// MaxEntries 按样本数计，默认 50,000。MaxBytes 按已编码的样本计，默认 16 MiB。
	MaxEntries int64 `yaml:"max_entries" json:"max_entries"`
	MaxBytes   int64 `yaml:"max_bytes" json:"max_bytes"`
	// RetainSec 默认 24 小时。ReplayRatePerSec 为每秒最多补发的请求数，默认 4。
	RetainSec        int64 `yaml:"retain_sec" json:"retain_sec"`
	ReplayRatePerSec int   `yaml:"replay_rate_per_sec" json:"replay_rate_per_sec"`
}

// Normalized supplies safe defaults even for configurations loaded without
// DefaultConfig. A packet must not outlive the service receipt window.
func (c HostMetricsConfig) Normalized() HostMetricsConfig {
	if c.MaxEntries <= 0 {
		c.MaxEntries = 50000
	}
	if c.MaxBytes <= 0 {
		c.MaxBytes = 16 << 20
	}
	if c.RetainSec <= 0 {
		c.RetainSec = 86400
	}
	if c.ReplayRatePerSec <= 0 {
		c.ReplayRatePerSec = 4
	}
	c.MaxEntries = min(c.MaxEntries, 500000)
	c.MaxBytes = min(c.MaxBytes, 256<<20)
	c.RetainSec = min(c.RetainSec, 86400)
	c.ReplayRatePerSec = min(c.ReplayRatePerSec, 20)
	return c
}

// ReportSpoolConfig 是任务结果 spool 的容量与保留期。
// 缺省上限是本单新增的（此前无上限）：10000 条 / 256MB，超限淘汰最旧。
type ReportSpoolConfig struct {
	// MaxEntries 条数上限；<=0 取缺省 10000。
	MaxEntries int `yaml:"max_entries" json:"max_entries"`
	// MaxBytes 字节上限；<=0 取缺省 256MB。
	MaxBytes int64 `yaml:"max_bytes" json:"max_bytes"`
	// RetainSec 保留期（秒）；0 = 不按时间淘汰（缺省，历史行为）。
	RetainSec int `yaml:"retain_sec" json:"retain_sec"`
}

// TelemetrySpoolConfig 是插件遥测磁盘 spool 的容量、保留期与补发限速。
type TelemetrySpoolConfig struct {
	// MaxMB 容量上限（MB）；0 = 沿用历史字段
	// control_plane.telemetry_spool_max_mb（其为 0 时取缺省 256MB）。
	// 显式声明本字段时以本字段为准——新配置请写这里。
	MaxMB int64 `yaml:"max_mb" json:"max_mb"`
	// MaxEntries 条数上限；0 = 不限条数（缺省，仅按字节配额，历史行为）。
	MaxEntries int `yaml:"max_entries" json:"max_entries"`
	// RetainSec 保留期（秒）；0 = 不按时间淘汰（缺省，历史行为）。
	RetainSec int `yaml:"retain_sec" json:"retain_sec"`
	// ReplayRatePerSec 恢复后 spool 补发限速（条/秒，manage-agent#43），
	// 避免长断线恢复瞬间的补发突发打爆控制面；<=0 = 不限速。缺省 20。
	ReplayRatePerSec int `yaml:"replay_rate_per_sec" json:"replay_rate_per_sec"`
}

// TelemetrySpoolMaxMB 解析 telemetry spool 容量上限（MB）：本节字段优先，
// 未声明（0）时回落历史字段 control_plane.telemetry_spool_max_mb，仍为 0
// 取缺省 256。保留 legacy 字段是为了旧配置零改动继续生效。
func (c *Config) TelemetrySpoolMaxMB() int64 {
	if c == nil {
		return 256
	}
	if c.Persistence.TelemetrySpool.MaxMB > 0 {
		return c.Persistence.TelemetrySpool.MaxMB
	}
	if c.ControlPlane.TelemetrySpoolMaxMB > 0 {
		return c.ControlPlane.TelemetrySpoolMaxMB
	}
	return 256
}

// TelemetrySpoolMaxBytes 是 TelemetrySpoolMaxMB 的字节形态（运行态消费方
// 直接用，避免各自移位出错）。
func (c *Config) TelemetrySpoolMaxBytes() int64 {
	return c.TelemetrySpoolMaxMB() << 20
}

// EdgeConfig 是边缘节点离线自治（manage-agent#43）。
//
// 离线探测（edge.Tracker）在 HTTP 控制面模式下始终启用：心跳/轮询失败
// 连击即记录离线窗口，起止随心跳 edge 块与 manage_agent_edge_* 指标上报
// ——纯观测、零动作开销。Enabled 只闸「本地计划」执行：断线期间按本地
// 策略跑只读采集/诊断并落遥测 spool，恢复后限速补发。
type EdgeConfig struct {
	// Enabled 本地计划总开关；缺省 false（离线探测不受此开关影响）。
	Enabled bool `yaml:"enabled" json:"enabled"`
	// OfflineFailureThreshold 连续失败多少次判定离线；<=0 取缺省 3。
	// 实际判定延迟 = 阈值 × 最快探测周期（心跳 60s；命令轮询 5s 若开启）。
	OfflineFailureThreshold int `yaml:"offline_failure_threshold" json:"offline_failure_threshold"`
	// LocalPlans 是本地只读计划列表。json omitempty 与 DenyCommands 同款：
	// 消除 nil/空切片在 CanonicalVersion 往返（Materialize → Parse）时的
	// null vs [] 漂移，保证 #28 声明式对账的版本稳定。
	LocalPlans []LocalPlanConfig `yaml:"local_plans" json:"local_plans,omitempty"`
}

// LocalPlanConfig 是一条本地计划（节点侧声明，可经 #28 配置下发）。
// 计划只在离线窗口内执行，且只允许只读动作：kind 必须命中只读白名单，
// command 还要过本地策略 CheckCommand，plugin 要过 CheckAction("plugin_action")。
type LocalPlanConfig struct {
	// Name 计划名（观测标签与心跳计数键，进程内应唯一）。
	Name string `yaml:"name" json:"name"`
	// Kind 计划类型：collect_metric（采集）或 diag_snapshot（诊断快照）。
	// 其他值一律拒绝——离线窗口只跑只读动作（与 #29 的拒绝语义一致）。
	Kind string `yaml:"kind" json:"kind"`
	// IntervalSec 执行周期（秒）；<=0 的计划视为非法并跳过。
	IntervalSec int `yaml:"interval_sec" json:"interval_sec"`
	// Enabled 单计划开关；缺省 false。
	Enabled bool `yaml:"enabled" json:"enabled"`
	// Command 只读 shell 命令（与 Plugin/内置采集三选一）。执行前过本地
	// 策略 CheckCommand，输出截断后按 kind 对应的数据类型落遥测 spool。
	Command string `yaml:"command" json:"command,omitempty"`
	// Plugin 驱动已有插件立即跑一轮（与 Command 二选一）；插件数据走既有
	// socket → 遥测管道 → spool 链路，离线时自然落盘。
	Plugin string `yaml:"plugin" json:"plugin,omitempty"`
	// TimeoutSec 单次执行超时（秒）；<=0 取缺省 30。
	TimeoutSec int `yaml:"timeout_sec" json:"timeout_sec"`
}

// MetricsConfig 控制 agent 本地指标面（Prometheus 拉取式 /metrics）。
//
// 与 control_plane.enable_metrics（把主机样本推给控制台「整机监控」页）
// 互补：本节是运维侧抓取面，供 Prometheus/Grafana 拉取 agent 自身健康与
// 主机资源。缺省开启且仅监听回环——agent 依旧不暴露对外端口；bind 失败
// 只降级为日志，不影响主职责。
type MetricsConfig struct {
	// Enabled 总开关；缺省 true。
	Enabled bool `yaml:"enabled" json:"enabled"`
	// Listen 是抓取端点监听地址；缺省 127.0.0.1:19714。
	// 改成 0.0.0.0 会把指标面暴露到网络，需自行确保防火墙/鉴权。
	Listen string `yaml:"listen" json:"listen"`
	// Path 是抓取路径；缺省 /metrics。
	Path string `yaml:"path" json:"path"`
	// Host 为 true 时 scrape 现场读 /proc 输出主机资源指标
	// （host_*）；关闭后仅保留 agent 自身指标。缺省 true。
	Host bool `yaml:"host" json:"host"`
}

// PolicyConfig 是节点本地策略配置（manage-agent#29）。
//
// 策略引擎与配置模型的单一事实源在插件仓共享库
// github.com/tuxbuddy/manage-plugins/policy（宿主与插件进程共用同一套
// 裁决语义）；这里用类型别名保留宿主侧既有的 config.PolicyConfig 引用。
type PolicyConfig = policy.Config

// ControlPlaneConfig 启用后 agent 走 HTTP 协议直连 manage-service：
// 注册（一次性/共享注册令牌）→ 心跳 → 拉取仓库配置并 ack，不再建立 TCP 帧连接。
type ControlPlaneConfig struct {
	Enabled              bool   `yaml:"enabled" json:"enabled"`
	BaseURL              string `yaml:"base_url" json:"base_url"`
	RegisterToken        string `yaml:"register_token" json:"register_token,omitempty"`
	AgentToken           string `yaml:"agent_token" json:"agent_token,omitempty"`
	CAFile               string `yaml:"ca_file" json:"ca_file,omitempty"`
	ClientCertFile       string `yaml:"client_cert_file" json:"client_cert_file,omitempty"`
	ClientKeyFile        string `yaml:"client_key_file" json:"client_key_file,omitempty"`
	InsecureSkipVerify   bool   `yaml:"insecure_skip_verify" json:"insecure_skip_verify,omitempty"`
	HeartbeatIntervalSec int    `yaml:"heartbeat_interval_sec" json:"heartbeat_interval_sec,omitempty"`
	// ClientCertIssuer 非空 = 显式声明控制面在注册时签发客户端证书（mTLS
	// 签发端，issue #67）。只有此时才允许「state 已有身份仍为换证书重注册」；
	// 缺省空 = 注册只在 state 缺身份时发生，register_token 是否配置不再触发
	// 重注册（release 控制面缺省禁用共享注册令牌，强制重注册会 403 死锁、
	// 心跳永不启动，节点静默 offline）。
	ClientCertIssuer string `yaml:"client_cert_issuer" json:"client_cert_issuer,omitempty"`
	// ApplyRepositories 为 true 时，agent 会把控制面下发的仓库配置文件落盘并执行刷新命令。
	ApplyRepositories bool `yaml:"apply_repositories" json:"apply_repositories,omitempty"`
	// RepoApplyRoot 是落盘根目录，测试时可指向临时目录；缺省 "/"。
	RepoApplyRoot string `yaml:"repo_apply_root" json:"repo_apply_root,omitempty"`
	// StateFile 保存 agent_id 与 agent_token；缺省 <data_dir>/http-agent-state.json。
	StateFile string `yaml:"state_file" json:"state_file,omitempty"`
	// ExecuteCommands 为 true 时，agent 轮询并执行控制面下发的命令任务。
	// 默认关闭：远程命令执行属于高危能力，需显式开启。
	ExecuteCommands bool `yaml:"execute_commands" json:"execute_commands,omitempty"`
	// CommandPollIntervalSec 命令任务轮询周期；缺省 5 秒，最小 2 秒。
	CommandPollIntervalSec int `yaml:"command_poll_interval_sec" json:"command_poll_interval_sec,omitempty"`
	// CommandWorkers 并发执行命令的 worker 数；缺省 2，最大 8。
	CommandWorkers int `yaml:"command_workers" json:"command_workers,omitempty"`
	// CommandWorkDir 命令执行目录；缺省 <data_dir>。
	CommandWorkDir string `yaml:"command_work_dir" json:"command_work_dir,omitempty"`
	// CommandMaxOutputBytes 单条命令回传输出上限；缺省 256 KiB。
	CommandMaxOutputBytes int64 `yaml:"command_max_output_bytes" json:"command_max_output_bytes,omitempty"`
	// EnableTerminal 为 true 且 ExecuteCommands 也为 true 时开启远程终端 worker
	// （轮询 terminal-work 并维持持久 shell 进程）。默认关闭：交互式 shell 属高危能力。
	EnableTerminal bool `yaml:"enable_terminal" json:"enable_terminal,omitempty"`
	// TerminalPollIntervalMs 终端输入/输出轮询周期（毫秒）；缺省 300，最小 100。
	TerminalPollIntervalMs int `yaml:"terminal_poll_interval_ms" json:"terminal_poll_interval_ms,omitempty"`
	// TerminalIdlePollIntervalMs 上一轮没有活跃会话时的空闲轮询周期（毫秒），
	// #115：固定 300ms 空闲轮询拖垮控制面接入面。缺省 2000（空闲请求量降到
	// 1/6.7）；出现新会话立刻切回 terminal_poll_interval_ms。显式置 0 = 沿用
	// terminal_poll_interval_ms（关闭自适应，行为与历史一致）。
	TerminalIdlePollIntervalMs int `yaml:"terminal_idle_poll_interval_ms" json:"terminal_idle_poll_interval_ms,omitempty"`
	// TerminalLongPoll 为 true 时 terminal-work 带 wait_ms=20000 长轮询（需
	// 服务端 TERMINAL_LONG_POLL_ENABLED 同步打开，否则服务端忽略该参数、
	// 行为退化为短轮询 + 自适应间隔）。缺省 false。
	TerminalLongPoll bool `yaml:"terminal_long_poll" json:"terminal_long_poll,omitempty"`
	// EnableFileManager 为 true 时开启只读文件管理 worker（轮询 file-work，
	// 执行 list / stat / read / download 四种只读操作）。默认关闭：
	// 在线读取宿主机文件属于敏感能力，需按节点显式开启。
	EnableFileManager bool `yaml:"enable_file_manager" json:"enable_file_manager,omitempty"`
	// FileRoot 是文件管理的路径根：裸机 / systemd 填 "/"；k8s 容器把宿主根
	// 挂到 /host 后填 "/host"。留空回退 "/"。所有读取都限制在该根之内，
	// 符号链接按该根重新落地（绝对链接不按容器根解析）。
	FileRoot string `yaml:"file_root" json:"file_root,omitempty"`
	// FileDenyPaths 追加拒绝路径（宿主机逻辑路径前缀，如 "/var/log/private"），
	// 与内置拒绝清单（/proc /sys /dev /var/lib/kubelet /var/lib/docker
	// /var/lib/containerd）合并；内置项不可通过配置移除。
	FileDenyPaths []string `yaml:"file_deny_paths" json:"file_deny_paths,omitempty"`
	// FilePollIntervalMs 文件工作轮询周期（毫秒）；缺省 1000，最小 200。
	FilePollIntervalMs int `yaml:"file_poll_interval_ms" json:"file_poll_interval_ms,omitempty"`
	// FileIdlePollIntervalMs 上一轮没有文件请求时的空闲轮询周期（毫秒）；
	// 缺省 3000。
	FileIdlePollIntervalMs int `yaml:"file_idle_poll_interval_ms" json:"file_idle_poll_interval_ms,omitempty"`
	// FileDownloadMaxBytes 单文件下载上限（字节）；缺省 64 MiB，硬上限 512 MiB。
	FileDownloadMaxBytes int64 `yaml:"file_download_max_bytes" json:"file_download_max_bytes,omitempty"`
	// CommandHostRoot 非空时命令 chroot 到该目录后执行，通常填容器里挂载的
	// 宿主机根（k8s DaemonSet 为 /host）。为空则在容器内执行（上游默认行为）。
	// 主机排障类命令（df / tail /var/log / journalctl）只有切到宿主机根才有意义。
	//
	// hostRoot 生效即进入特权执行面（issue #5）：命令必须命中内置只读诊断
	// 白名单（或 CommandHostAllow 扩展）才执行，否则以 denied 回执。
	CommandHostRoot string `yaml:"command_host_root" json:"command_host_root,omitempty"`
	// CommandHostAllow 扩展特权面命令白名单（逐 token 匹配 + 单 token glob，
	// 如 "tail -n * /var/log/*"）。命中内置集合或本列表才放行；不命中即拒绝。
	CommandHostAllow []string `yaml:"command_host_allow" json:"command_host_allow,omitempty"`
	// CommandHostDeny 特权面命令黑名单，命中即拒绝，优先于白名单。
	// 用于从内置集合里抠掉个别形态（如 "cat /var/log/*"）。
	CommandHostDeny []string `yaml:"command_host_deny" json:"command_host_deny,omitempty"`

	// Outbox 是命令/运维结果的本地持久化 Outbox（issue #3）。
	Outbox OutboxConfig `yaml:"outbox" json:"outbox"`

	// EnableOps 开启运维任务轮询（升级/重启/配置下发回取/物料执行/包安装）。
	// 远程运维属于高危能力，默认关闭，需显式启用。
	EnableOps bool `yaml:"enable_ops" json:"enable_ops,omitempty"`
	// OpsPollIntervalSec 运维任务轮询周期；缺省 10 秒，最小 3 秒。
	OpsPollIntervalSec int `yaml:"ops_poll_interval_sec" json:"ops_poll_interval_sec,omitempty"`
	// OpsApplyRoot 配置下发/回取的根目录；缺省 "/"。
	OpsApplyRoot string `yaml:"ops_apply_root" json:"ops_apply_root,omitempty"`
	// AllowUpgrade 允许 upgrade 动作（替换当前二进制并退出，由 systemd 拉起）。
	AllowUpgrade bool `yaml:"allow_upgrade" json:"allow_upgrade,omitempty"`
	// UpgradeKeysFile 是升级包签名校验的受信任公钥集合（ed25519 PEM，
	// 可含多把公钥，支持轮换）；UpgradeRevokedKeysFile 是吊销列表
	// （每行一个 key_id，# 开头为注释）。配置即强制：升级任务必须携带
	// 通过 keyring 校验的 ed25519 签名，否则拒绝（issue #4）。
	UpgradeKeysFile        string `yaml:"upgrade_keys_file" json:"upgrade_keys_file,omitempty"`
	UpgradeRevokedKeysFile string `yaml:"upgrade_revoked_keys_file" json:"upgrade_revoked_keys_file,omitempty"`
	// UpgradeRequireSignature 为 true 时，即使尚未配置公钥文件也拒绝
	// 无签名的升级动作（fail closed）；缺省 false = 仅在公钥可用时强制。
	UpgradeRequireSignature bool `yaml:"upgrade_require_signature" json:"upgrade_require_signature,omitempty"`
	// AllowRestart 允许 restart 动作（退出进程，由 supervisor 拉起）。
	AllowRestart bool `yaml:"allow_restart" json:"allow_restart,omitempty"`
	// AllowPackageInstall 允许 package_install 动作（dnf/apt）。
	AllowPackageInstall bool `yaml:"allow_package_install" json:"allow_package_install,omitempty"`
	// AllowPluginManagement 允许 plugin_action 动作（插件查询/运行/停止/启停/安装/卸载并回写 YAML）。
	// 修改本地插件配置属于高危能力，默认关闭。
	AllowPluginManagement bool `yaml:"allow_plugin_management" json:"allow_plugin_management,omitempty"`
	// PluginsConfDir 是插件 YAML 配置目录；HTTP 模式安装/卸载插件时需要。
	// 启动时由全局 plugins_conf_dir 注入。
	PluginsConfDir string `yaml:"plugins_conf_dir" json:"plugins_conf_dir,omitempty"`
	// PluginSocket 是 HTTP 模式下接收本机插件数据的 Unix socket；缺省
	// /opt/manage-agent/var/chan.sock（与插件 SDK 的默认路径一致）。
	PluginSocket string `yaml:"plugin_socket" json:"plugin_socket,omitempty"`
	// TelemetrySpoolDir 是插件遥测磁盘 spool 目录（issue #8）：events/
	// artifacts 级载荷在队列溢出或上传失败时落盘、控制面恢复后补发。
	// 缺省 <data_dir>/telemetry/spool。
	TelemetrySpoolDir string `yaml:"telemetry_spool_dir" json:"telemetry_spool_dir,omitempty"`
	// TelemetrySpoolMaxMB 是 spool 容量上限（MB）；缺省 256。超限按层级
	// 淘汰最旧（事件积压不挤掉制品，反之亦然）。
	TelemetrySpoolMaxMB int64 `yaml:"telemetry_spool_max_mb" json:"telemetry_spool_max_mb,omitempty"`
	// EnableMetrics 开启内置指标采集与上报。
	EnableMetrics bool `yaml:"enable_metrics" json:"enable_metrics,omitempty"`
	// MetricsIntervalSec 指标上报周期；缺省 60 秒，最小 10 秒。
	MetricsIntervalSec int `yaml:"metrics_interval_sec" json:"metrics_interval_sec,omitempty"`
	// MetricsHostRoot 非空时主机指标（cpu/load/mem/disk/net）从 <root>/proc 与
	// <root>（根文件系统）读取——容器内 agent 把宿主根只读挂载（如 /host）后
	// 配 /host，磁盘/内存等口径即为宿主机而非容器命名空间；空 = 容器内口径
	//（宿主机直装不受影响）。非法路径自动告警回退。
	MetricsHostRoot string `yaml:"metrics_host_root" json:"metrics_host_root,omitempty"`
	// EnableProcessTopK 开启进程级 Top-K 快照上报（Epic#12 §1「进程级 Top-K」，
	// manage-service#54）：每个周期按 CPU 占用与常驻内存各取 Top-N 个进程，
	// 经既有 metrics 上报链路送控制面（落 ClickHouse / 关系库）。
	// 缺省 false——进程级序列是控制面存储容量的主要增量之一（1000 节点约
	// +2.9% 样本/日），按需开启而非默认倾泻。
	EnableProcessTopK bool `yaml:"enable_process_top_k" json:"enable_process_top_k,omitempty"`
	// ProcessTopKTopN 每窗口每指标的 Top-N 条数；缺省 10，硬上限 50。
	ProcessTopKTopN int `yaml:"process_top_k_top_n" json:"process_top_k_top_n,omitempty"`
	// ProcessTopKIntervalSec 进程级 Top-K 采集周期；缺省 60 秒，最小 30 秒。
	// 与主机指标面分开周期：进程级序列不需要跟主机指标同频。
	ProcessTopKIntervalSec int `yaml:"process_top_k_interval_sec" json:"process_top_k_interval_sec,omitempty"`
	// ProcessTopKMaxProcesses 单次扫描的 /proc 进程数上限；缺省 4096。
	ProcessTopKMaxProcesses int `yaml:"process_top_k_max_processes" json:"process_top_k_max_processes,omitempty"`
	// ProcessTopKExtraFields 开启进程域 FD/线程榜（manage-agent#80）：
	// 在 CPU/RSS 榜之外增发 topk.process.fd_size / topk.process.nthreads
	// 两个独立 Top-K 榜（fd 是 fd 上限扩容值 FDSize，非实际打开数，help
	// 口径见字典）。**缺省 false**——fd/线程榜用于长周期泄漏趋势（数据库/
	// 网关类节点价值大，边缘节点无意义），且开启后每进程每 tick 多读一次
	// /proc/<pid>/status（进程数有界，最坏 max_processes 次/tick）；
	// fd 大户与 RSS/CPU 榜可完全不相交，排序需要全量值，无法只读榜单进程。
	ProcessTopKExtraFields bool `yaml:"process_top_k_extra_fields" json:"process_top_k_extra_fields,omitempty"`
	// EnableInventory 开启软件包/补丁/插件/系统参数清单上报。
	EnableInventory bool `yaml:"enable_inventory" json:"enable_inventory,omitempty"`
	// InventoryIntervalSec 清单上报周期；缺省 6 小时，最小 5 分钟。
	InventoryIntervalSec int `yaml:"inventory_interval_sec" json:"inventory_interval_sec,omitempty"`
	// ArtifactDir 物料下载临时目录；缺省 <data_dir>/artifacts。
	ArtifactDir string `yaml:"artifact_dir" json:"artifact_dir,omitempty"`
	// KeepArtifactWorkdir 为 true 时 run_artifact 工作目录执行后保留，
	// 交给 WorkDirCleaner 按 TTL 回收（排障用）；缺省 false = 执行后立即
	// 清理（#117：HTTP 模式工作目录此前从不清理，磁盘无界增长）。
	KeepArtifactWorkdir bool `yaml:"keep_artifact_workdir" json:"keep_artifact_workdir,omitempty"`
}

// SelfUpdateConfig 配置独立自助升级通道（清单 schema: agent-release-manifest/v1）。
//
// 该通道不依赖控制面任务、也不依赖 SSH：agent 自己拉清单、自己校验、
// 自己替换二进制，失败自动回滚。默认关闭 —— 升级属于高危能力，
// 与 execute_commands / enable_ops / allow_upgrade 同一纪律。
type SelfUpdateConfig struct {
	// Enabled 总开关；缺省 false。
	Enabled bool `yaml:"enabled" json:"enabled"`
	// ManifestURL 是版本清单地址（https）。
	ManifestURL string `yaml:"manifest_url" json:"manifest_url,omitempty"`
	// Channel 是通道：stable / beta。
	Channel string `yaml:"channel" json:"channel,omitempty"`
	// KeysFile 是受信任的签名公钥文件；RevokedKeysFile 是吊销列表。
	KeysFile        string `yaml:"keys_file" json:"keys_file,omitempty"`
	RevokedKeysFile string `yaml:"revoked_keys_file" json:"revoked_keys_file,omitempty"`
	// CAFile 是校验清单/制品 HTTPS 时使用的 CA；为空则用系统根证书。
	CAFile string `yaml:"ca_file" json:"ca_file,omitempty"`
	// InsecureSkipVerify 跳过 TLS 校验；默认 false，开启会留审计事件。
	InsecureSkipVerify bool `yaml:"insecure_skip_verify" json:"insecure_skip_verify,omitempty"`
	// AuthToken 是拉清单时附带的令牌（可选）。
	AuthToken string `yaml:"auth_token" json:"auth_token,omitempty"`
	// PollIntervalSec 轮询周期（最小 300）；JitterSec 是抖动上限。
	PollIntervalSec int `yaml:"poll_interval_sec" json:"poll_interval_sec,omitempty"`
	JitterSec       int `yaml:"jitter_sec" json:"jitter_sec,omitempty"`
	// DownloadTimeoutSec 单次下载超时。
	DownloadTimeoutSec int `yaml:"download_timeout_sec" json:"download_timeout_sec,omitempty"`
	// MinFreeMB 下载前的可用空间下限。
	MinFreeMB int64 `yaml:"min_free_mb" json:"min_free_mb,omitempty"`
	// MaxVersion 是版本上限（人工灰度闸门）；AllowDowngrade 允许降级。
	MaxVersion     string `yaml:"max_version" json:"max_version,omitempty"`
	AllowDowngrade bool   `yaml:"allow_downgrade" json:"allow_downgrade,omitempty"`
	// AllowInContainer 保留给将来支持容器内自更新；当前实现恒拒绝容器形态。
	AllowInContainer bool `yaml:"allow_in_container" json:"allow_in_container,omitempty"`
	// HealthCheckTimeoutSec 预留：升级后的健康确认当前由「启动自检 + 启动次数」判定，尚未按时间窗实现；设置它不会有任何效果（规格 §15）。
	HealthCheckTimeoutSec int `yaml:"health_check_timeout_sec" json:"health_check_timeout_sec,omitempty"`
	// MaxBootAttempts 是判定崩溃循环的启动次数阈值；缺省 2。
	MaxBootAttempts int `yaml:"max_boot_attempts" json:"max_boot_attempts,omitempty"`
	// ReportToControlPlane 开启后把 journal 事件补报给控制面（journal 本地先写，补报失败下一轮重试）；仅 HTTP 控制面模式生效。缺省 true。
	ReportToControlPlane bool `yaml:"report_to_control_plane" json:"report_to_control_plane,omitempty"`
}

// OutboxConfig 控制命令/运维结果的本地持久化 Outbox（issue #3）。
//
// 结果先落盘再回传：回传成功前崩溃/断线，重启后由补发循环重投，
// 按 (task_id, attempt, fencing_token) 幂等去重。所有字段可选，
// 零值由 outbox.DefaultLimits 兜底。
type OutboxConfig struct {
	// Enable 总开关。默认 true（execute_commands / enable_ops 开启时生效）。
	// 打开后数据库落在 <data_dir>/report_outbox.db（可用 db_path 覆盖）。
	Enable bool `yaml:"enable" json:"enable"`
	// DBPath SQLite 文件路径；空 = <data_dir>/report_outbox.db。
	DBPath string `yaml:"db_path" json:"db_path,omitempty"`
	// MaxEntries 条目总数上限；超出先淘汰最旧 acked。缺省 10000。
	MaxEntries int `yaml:"max_entries" json:"max_entries,omitempty"`
	// PendingCap 未投递条目上限；超出淘汰最旧 pending 并告警。缺省 2000。
	PendingCap int `yaml:"pending_cap" json:"pending_cap,omitempty"`
	// RetainAckedSec 已投递条目保留秒数（观测窗口）。缺省 3600。
	RetainAckedSec int `yaml:"retain_acked_sec" json:"retain_acked_sec,omitempty"`
	// ReplayIntervalSec 补发循环周期秒数。缺省 5，最小 2。
	ReplayIntervalSec int `yaml:"replay_interval_sec" json:"replay_interval_sec,omitempty"`
	// MaxSendAttempts 单条补发尝试上限，超过标记 exhausted 并告警。缺省 20。
	MaxSendAttempts int `yaml:"max_send_attempts" json:"max_send_attempts,omitempty"`
}

// TaskrunnerConfig 控制 run_artifact 任务的本地落盘与清理策略。
//
// 每次下发任务，agent 会在 <DataDir>/tasks/<task_id>/ 下写入
// artifact.tar.gz 与 work/ 解压目录。为避免长期堆积占用磁盘，
// agent 启动时会拉起一个周期性 sweep 的清理协程：扫描 tasks 根
// 目录的子目录，按 mtime 删除超过 TTL 的（runner 每次写文件都会
// 刷新 mtime，所以"近 TTL 内仍活动"的任务不会被误删）。
//
// 字段缺省时由 taskrunner.NewWorkDirCleaner 兜底：TTL 24h、interval
// = TTL/4 且不小于 1 分钟。生产建议显式声明以方便排障。
type TaskrunnerConfig struct {
	// WorkDirTTLSec 任务子目录在最后一次活动后的保留秒数；<=0 走默认 86400。
	WorkDirTTLSec int `yaml:"workdir_ttl_sec" json:"workdir_ttl_sec,omitempty"`
	// WorkDirCleanupIntervalSec 清理 sweep 的周期秒数；<=0 走默认 ttl/4（≥60s）。
	WorkDirCleanupIntervalSec int `yaml:"workdir_cleanup_interval_sec" json:"workdir_cleanup_interval_sec,omitempty"`
}

// FingerprintConfig 控制 agent 首次注册时的本机指纹探测行为。
//
// PreferIface 非空时优先选中该名称的网卡；为空时走内置的瀑布选卡策略
// （RFC1918/CGNAT 优先 → 任意 UP 网卡兜底）。本配置只在注册分支有效，
// 对已拥有 client.crt 的已注册 agent 无影响。
type FingerprintConfig struct {
	PreferIface string `yaml:"prefer_iface"`
}

// CollectorConfig 控制内置采集器（可选）。
//
// 用途：在没有业务采集器接入的阶段，提供一个周期性的占位数据源，把
// 小包上报链路真正跑起来，用于端到端联调或演示。生产上建议关闭，
// 由业务侧自行接入采集器调用 Reporter.Report。
type CollectorConfig struct {
	Enabled      bool `yaml:"enabled"`
	IntervalSec  int  `yaml:"interval_sec"`
	PayloadBytes int  `yaml:"payload_bytes"`
}

// LargeDataConfig 调整 pull-protocol LargeReporter 的参数。所有字段均为
// 可选；缺失或零值会在启动时被 data 包替换为 DefaultLargeReporterConfig
// 的值。
//
// MaxDataSizeMB 默认将 Report() 限制在 20MB（规范
// agent-large-data-pull-client §"超尺寸载荷硬拒绝"）。
type LargeDataConfig struct {
	MaxDataSizeMB        int    `yaml:"max_data_size_mb"`
	PerFragmentTimeoutMs int    `yaml:"per_fragment_timeout_ms"`
	PerFragmentRetries   int    `yaml:"per_fragment_retries"`
	SessionTimeoutSec    int    `yaml:"session_timeout_sec"`
	ReqNewWaitTimeoutMs  int    `yaml:"req_new_wait_timeout_ms"`
	RestartRetries       int    `yaml:"restart_retries"`
	ResumeSkipOnMissing  *bool  `yaml:"resume_skip_on_missing"`
	OngoingDBPath        string `yaml:"ongoing_db_path"`
}

type CGroupConfig struct {
	Enabled    bool   `yaml:"enabled"`
	CPUPercent int    `yaml:"cpu_percent"`
	MemoryMB   int    `yaml:"memory_mb"`
	CGroupPath string `yaml:"cgroup_path"`
}

type LogConfig struct {
	Level  string `yaml:"level"`
	Output string `yaml:"output"`
}

func DefaultConfig() *Config {
	return &Config{
		HeartbeatInterval: 60,
		DataDir:           "/opt/manage-agent/data",
		CGroup: CGroupConfig{
			Enabled:    false,
			CPUPercent: 50,
			MemoryMB:   256,
			CGroupPath: "/sys/fs/cgroup/manage-agent",
		},
		Log: LogConfig{Level: "info", Output: "stdout"},
		ControlPlane: ControlPlaneConfig{
			HeartbeatIntervalSec: 60,
			RepoApplyRoot:        "/",
			// ExecuteCommands 默认关闭，部署时显式开启。
			CommandPollIntervalSec: 5,
			CommandWorkers:         2,
			CommandMaxOutputBytes:  256 << 10,
			TerminalPollIntervalMs: 300,
			// 空闲轮询周期缺省 2000ms（#115 决策点 D1 采纳建议值）：空闲快轮询
			// 没有业务价值，直接改默认值并把空闲请求量降到 1/6.7。
			TerminalIdlePollIntervalMs: 2000,
			FileRoot:                   "/",
			FilePollIntervalMs:         1000,
			FileIdlePollIntervalMs:     3000,
			FileDownloadMaxBytes:       64 << 20,
			OpsPollIntervalSec:         10,
			OpsApplyRoot:               "/",
			// 结果 Outbox 默认开启：结果先落盘再回传，断线/重启后补发。
			Outbox:               OutboxConfig{Enable: true},
			MetricsIntervalSec:   60,
			InventoryIntervalSec: 6 * 3600,
			// 进程级 Top-K 默认关闭（容量增量），参数给齐默认值便于显式开启。
			EnableProcessTopK:       false,
			ProcessTopKTopN:         10,
			ProcessTopKIntervalSec:  60,
			ProcessTopKMaxProcesses: 4096,
		},
		SelfUpdate: SelfUpdateConfig{
			// 默认关闭：升级是高危能力，必须显式开启。
			Enabled:               false,
			Channel:               "stable",
			PollIntervalSec:       3600,
			JitterSec:             300,
			DownloadTimeoutSec:    900,
			MinFreeMB:             200,
			HealthCheckTimeoutSec: 120,
			MaxBootAttempts:       2,
			ReportToControlPlane:  true,
		},
		Metrics: MetricsConfig{
			// 本地抓取面默认开、仅回环：观测开箱即用，且不增加对外暴露面。
			Enabled: true,
			Listen:  "127.0.0.1:19714",
			Path:    "/metrics",
			Host:    true,
		},
		Persistence: PersistenceConfig{
			HostMetrics: HostMetricsConfig{}.Normalized(),
			// ReportSpool 上限是 #42 新增的缺省（此前无上限）：
			// 10000 条 / 256MB，超限淘汰最旧。
			ReportSpool: ReportSpoolConfig{
				MaxEntries: 10000,
				MaxBytes:   256 << 20,
				RetainSec:  0,
			},
			TelemetrySpool: TelemetrySpoolConfig{
				// MaxMB=0 → 回落 control_plane.telemetry_spool_max_mb → 256MB。
				MaxMB: 0,
				// MaxEntries 缺省 50000（#119）：此前 0 = 不限条数，只靠 256MB
				// 字节上限兜底；显式写 0 仍表示不限（历史行为保持）。
				MaxEntries:       50000,
				RetainSec:        0,
				ReplayRatePerSec: 20, // #43 恢复补发限速，防突发
			},
			WatermarkPercent: 80,
		},
		Edge: EdgeConfig{
			// 本地计划默认关闭：离线自治需显式声明才启用。
			Enabled:                 false,
			OfflineFailureThreshold: 3,
		},
		K8s: K8sConfig{
			// 采集缺省开启（只读、无凭据、逐项降级为结构化 unsupported）；
			// node_api.server 缺省为空 = k8s.node 不带集群身份。
			Enabled:           true,
			ReportIntervalSec: 300,
		},
	}
}

// Load 读取并解析配置文件。
//
// 先用 DefaultConfig() 预填缺省值，再交给 oekit config.LoadFile 展开
// ${VAR} 占位符并覆盖 YAML 显式值——与旧实现「ReadFile + Parse」的
// 「默认值 + YAML 覆盖」语义一致。错误文案保持历史分类：读盘失败
// （不存在/权限/目录）为 "read config: ..."，解析/展开失败为
// "parse config..."; oekit 的具体错误链（ErrParse / ErrEnvExpand）
// 经 %w 保留，调用方仍可用 errors.Is 分流。
//
// 同 Parse：不启用 config.WithStrict()，避免存量配置中已下线的旧键
// （gateway_addrs 等）在升级后被当作未知键拒载。
func Load(path string) (*Config, error) {
	cfg := DefaultConfig()
	if err := ekitconfig.LoadFile(path, cfg); err != nil {
		if errors.Is(err, ekitconfig.ErrParse) ||
			errors.Is(err, ekitconfig.ErrEnvExpand) ||
			errors.Is(err, ekitconfig.ErrTagPass) {
			return nil, fmt.Errorf("parse config: %w", err)
		}
		return nil, fmt.Errorf("read config: %w", err)
	}
	return cfg, nil
}
