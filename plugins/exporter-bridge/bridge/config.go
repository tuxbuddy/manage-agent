package bridge

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// 插件缺省常量（可被 app.conf.yml 的 bridge: 节覆盖）。
const (
	// DefaultScrapePath 是默认抓取路径。
	DefaultScrapePath = "/metrics"
	// DefaultIntervalSec 是默认抓取间隔（秒）。
	DefaultIntervalSec = 30.0
	// MinIntervalSec 是抓取间隔下限（秒）：过密的抓取只会放大开销。
	MinIntervalSec = 1.0
	// MinProbeIntervalSec 是 probe 间隔下限（秒）；生产建议 >= 10，低于 1s
	// 仅供测试加速（拨测目标数 × 频率共同决定开销）。
	MinProbeIntervalSec = 0.01
	// DefaultConcurrency 是同时在途抓取/拨测上限缺省值。
	DefaultConcurrency = 4
	// DefaultTimeoutSec 是单次 HTTP 抓取/拨测超时缺省值（秒）。
	DefaultTimeoutSec = 10.0
	// DefaultRestartBackoffMs 是子进程崩溃重启指数退避基数（毫秒）。
	DefaultRestartBackoffMs = 1000
	// DefaultRestartBackoffMaxMs 是退避上限（毫秒）。
	DefaultRestartBackoffMaxMs = 30000
	// DefaultStopGraceSec 是 SIGTERM 后等待子进程退出的宽限（秒），超时 SIGKILL。
	DefaultStopGraceSec = 5.0
	// DefaultHealthTimeoutSec 是子进程健康检查等待（秒）。
	DefaultHealthTimeoutSec = 15.0
	// DefaultHealthPollMs 是健康检查轮询间隔（毫秒）。
	DefaultHealthPollMs = 100
	// DefaultMaxBodyBytes 是响应体读取上限（10 MiB）：有界读取，超限报错。
	DefaultMaxBodyBytes = 10 << 20
	// DefaultMaxSeries 是逐 exporter 序列硬上限缺省值（超限截断并计数）。
	DefaultMaxSeries = 2000
	// DefaultMaxBufferedItems 是待推送缓冲条目上限（超限丢最旧）。
	DefaultMaxBufferedItems = 20000
	// MaxProbeTargets 是 probe 目标数上限保护（#98：目标数 × module 数 = 序列上限）。
	MaxProbeTargets = 256
	// ChunkMetrics 是单条 MetricsData 的指标条数上限：PushMetricsDataBatch
	// 单帧 200KB，按 500 条/条目切分留足余量。
	ChunkMetrics = 500
	// GroupName 是 MetricsData.MetricGroup.Name：控制面按插件归组。
	GroupName = "exporter_bridge"
)

// AppConfig 是 exporter-bridge 插件的配置（app.conf.yml + conf/*.yml 实例）。
type AppConfig struct {
	App struct {
		// PushIntervalSec 是汇总推送间隔（秒）。
		PushIntervalSec float64 `yaml:"push_interval"`
		// LogLevel 取值 debug/info/warn/error。
		LogLevel string `yaml:"log_level"`
	} `yaml:"app"`

	// Bridge 是桥接底座全局参数。
	Bridge Globals `yaml:"bridge"`

	// Exporters 是实例列表：app.conf.yml 内联的 exporters[]（可选）+
	// conf/*.yml 逐文件一条（与 kernel-monitor 同形态：实例 yml 与插件
	// 模块同仓交付，打包接入由编排者处理）。
	Exporters []*Exporter `yaml:"exporters"`
}

// Globals 是桥接底座全局参数。
type Globals struct {
	Concurrency         int     `yaml:"concurrency"`
	TimeoutSec          float64 `yaml:"timeout_seconds"`
	RestartBackoffMs    int     `yaml:"restart_backoff_ms"`
	RestartBackoffMaxMs int     `yaml:"restart_backoff_max_ms"`
	StopGraceSec        float64 `yaml:"stop_grace_seconds"`
	HealthTimeoutSec    float64 `yaml:"health_timeout_seconds"`
	HealthPollMs        int     `yaml:"health_poll_ms"`
	MaxBodyBytes        int64   `yaml:"max_body_bytes"`
	DefaultMaxSeries    int     `yaml:"default_max_series"`
	MaxBufferedItems    int     `yaml:"max_buffered_items"`
}

// fillDefaults 补齐缺省值（Load 与 NewRuntime 双侧兜底，测试直接构造
// AppConfig 时也不缺字段）。
func (g *Globals) fillDefaults() {
	if g.Concurrency <= 0 {
		g.Concurrency = DefaultConcurrency
	}
	if g.TimeoutSec <= 0 {
		g.TimeoutSec = DefaultTimeoutSec
	}
	if g.RestartBackoffMs <= 0 {
		g.RestartBackoffMs = DefaultRestartBackoffMs
	}
	if g.RestartBackoffMaxMs < g.RestartBackoffMs {
		g.RestartBackoffMaxMs = DefaultRestartBackoffMaxMs
	}
	if g.StopGraceSec <= 0 {
		g.StopGraceSec = DefaultStopGraceSec
	}
	if g.HealthTimeoutSec <= 0 {
		g.HealthTimeoutSec = DefaultHealthTimeoutSec
	}
	if g.HealthPollMs <= 0 {
		g.HealthPollMs = DefaultHealthPollMs
	}
	if g.MaxBodyBytes <= 0 {
		g.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if g.DefaultMaxSeries <= 0 {
		g.DefaultMaxSeries = DefaultMaxSeries
	}
	if g.MaxBufferedItems <= 0 {
		g.MaxBufferedItems = DefaultMaxBufferedItems
	}
}

// Exec 是 exec 型实例：随包分发的上游 exporter 二进制 + 启动参数。
type Exec struct {
	Path string   `yaml:"path"`
	Args []string `yaml:"args"`
}

// Requirement 是一条能力探测条件（#99/#100：无设备/无工具 → unsupported）。
// Kind 取值：file（文件/目录存在）、command（PATH 可执行）、glob（通配命中）。
type Requirement struct {
	Kind  string `yaml:"kind"`
	Value string `yaml:"value"`
}

// Requirements 是能力探测条件组：AnyOf 至少一条满足即具备能力；空组不检查。
type Requirements struct {
	AnyOf []Requirement `yaml:"any_of"`
}

// Probe 是一条拨测调度项（#98：target/module/interval）。
type Probe struct {
	// Target 是拨测目标（blackbox /probe 的 target 参数）。
	Target string `yaml:"target"`
	// Module 是 blackbox module 名（DNS/TCP/HTTP/ICMP 等预置 module）。
	Module string `yaml:"module"`
	// IntervalSec 是拨测间隔（秒）；<=0 时回落实例 interval。
	IntervalSec float64 `yaml:"interval"`
}

// Exporter 是一个 exporter 桥接实例配置。
type Exporter struct {
	// Name 是实例名（日志/自观测标签/冲突归属）。
	Name string `yaml:"name"`
	// Enabled 是逐实例开关，默认 false（关闭零子进程零抓取零序列）。
	Enabled bool `yaml:"enabled"`
	// Exec 与 Endpoint 二选一：exec = 随包二进制（子进程管理），endpoint =
	// 已运行的本机回环 URL。
	Exec     *Exec  `yaml:"exec"`
	Endpoint string `yaml:"endpoint"`
	// Port 是 exec 型子进程监听端口（scrape 目标端口；须与 args 里的
	// --web.listen-address 端口一致，否则拒绝）。
	Port int `yaml:"port"`
	// ScrapePath 是抓取路径，默认 /metrics。
	ScrapePath string `yaml:"scrape_path"`
	// IntervalSec 是抓取间隔（秒），<=0 用默认 30，下限 1。
	IntervalSec float64 `yaml:"interval"`
	// MetricAllow/MetricDeny 是指标名正则链：deny 优先于 allow；
	// allow 为空 = 全部放行。保留上游原名（#97 D3）。
	MetricAllow []string `yaml:"metric_allow"`
	MetricDeny  []string `yaml:"metric_deny"`
	// LabelDeny 是标签名正则链：命中的标签从 Tags 里剔除（有界标签）。
	LabelDeny []string `yaml:"label_deny"`
	// MaxSeries 是单轮导出序列硬上限（超限截断并累计 dropped 计数，不静默）；
	// <=0 用全局缺省。
	MaxSeries int `yaml:"max_series"`
	// Requires 是能力探测条件组（满足才启动；不满足 → 结构化 unsupported）。
	Requires *Requirements `yaml:"requires"`
	// RequireGroups + Groups：要求分组显式配置（#101 D1：默认空 → unsupported，
	// 避免动态 comm label 爆炸）。Groups 同时是分组名的有界清单。
	RequireGroups bool     `yaml:"require_groups"`
	Groups        []string `yaml:"groups"`
	// Probes 是拨测调度表（probe 型 exporter 用，如 blackbox；空 = 不拨测）。
	Probes []*Probe `yaml:"probes"`
}

// Load 加载主配置（app.conf.yml）与实例目录（conf/*.yml，按文件名排序），
// 并补齐缺省值。
func Load(mainPath, instanceDir string) (*AppConfig, error) {
	cfg := &AppConfig{}
	raw, err := os.ReadFile(mainPath)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", mainPath, err)
	}
	if err := yaml.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", mainPath, err)
	}
	if instanceDir != "" {
		entries, err := os.ReadDir(instanceDir)
		if err != nil {
			return nil, fmt.Errorf("read instance dir %s: %w", instanceDir, err)
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".yml") {
				continue
			}
			names = append(names, e.Name())
		}
		sort.Strings(names)
		for _, name := range names {
			path := filepath.Join(instanceDir, name)
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("read instance %s: %w", path, err)
			}
			var inst struct {
				Exporter *Exporter `yaml:"exporter"`
			}
			if err := yaml.Unmarshal(raw, &inst); err != nil {
				return nil, fmt.Errorf("parse instance %s: %w", path, err)
			}
			if inst.Exporter == nil {
				return nil, fmt.Errorf("instance %s: missing \"exporter:\" section", path)
			}
			cfg.Exporters = append(cfg.Exporters, inst.Exporter)
		}
	}
	if err := cfg.FillDefaults(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// FillDefaults 补齐全局与逐实例缺省值，并校验实例名唯一。
func (c *AppConfig) FillDefaults() error {
	c.Bridge.fillDefaults()
	if c.App.PushIntervalSec <= 0 {
		c.App.PushIntervalSec = 60
	}
	seen := map[string]bool{}
	for _, e := range c.Exporters {
		e.fillDefaults(c.Bridge)
		if seen[e.Name] {
			return fmt.Errorf("duplicate exporter name %q", e.Name)
		}
		seen[e.Name] = true
	}
	return nil
}

func (e *Exporter) fillDefaults(g Globals) {
	if e.ScrapePath == "" {
		e.ScrapePath = DefaultScrapePath
	}
	if !strings.HasPrefix(e.ScrapePath, "/") {
		e.ScrapePath = "/" + e.ScrapePath
	}
	if e.IntervalSec <= 0 {
		e.IntervalSec = DefaultIntervalSec
	}
	if e.IntervalSec < MinIntervalSec {
		e.IntervalSec = MinIntervalSec
	}
	if e.MaxSeries <= 0 {
		e.MaxSeries = g.DefaultMaxSeries
	}
	for _, p := range e.Probes {
		if p.IntervalSec <= 0 {
			p.IntervalSec = e.IntervalSec
		}
		if p.IntervalSec < MinProbeIntervalSec {
			p.IntervalSec = MinProbeIntervalSec
		}
	}
}

// UnsupportedReason 是结构化 unsupported 语义：原因码 + 细节。
// unsupported = 该实例不启动、不空转、不影响其他实例；原因码与细节同时进
// 结构化日志与自观测指标（exporter_bridge.exporter_unsupported）。
type UnsupportedReason struct {
	Code   string // 机器可读原因码（有界枚举）
	Detail string // 人类可读细节（来自错误文本）
}

// unsupported 原因码（有界枚举，控制面可据此告警/分组）。
const (
	ReasonConfigInvalid       = "config_invalid"        // name 缺失 / exec+endpoint 形态错误 / 端口缺失
	ReasonEndpointNotLoopback = "endpoint_not_loopback" // endpoint 非回环 URL
	ReasonListenNotLoopback   = "listen_not_loopback"   // exec args 显式非回环绑定
	ReasonListenUnverifiable  = "listen_unverifiable"   // exec args 无 --web.listen-address，无法证明回环
	ReasonListenPortMismatch  = "listen_port_mismatch"  // listen-address 端口与 port 配置不一致
	ReasonBadMetricFilter     = "bad_metric_filter"     // allow/deny/label_deny 正则编译失败
	ReasonBadProbeConfig      = "bad_probe_config"      // probes target/module 缺失或超上限
	ReasonCapabilityMissing   = "capability_missing"    // 能力探测不满足（无设备/无工具）
	ReasonGroupsEmpty         = "groups_empty"          // require_groups 且 groups 为空（#101 D1）
	ReasonExecStartFailed     = "exec_start_failed"     // 二进制缺失/权限不足（永久失败，不重试）
	ReasonSourceUnready       = "source_unready"        // 子进程长期不健康，停止管理（不空转）
	ReasonDuplicateSeries     = "duplicate_series"      // 跨 exporter 同名+同标签集冲突
	ReasonScrapeFailed        = "scrape_failed"         // 抓取持续失败（诊断用，由 scrape_error 细化）
)

// Validate 做纯配置层校验（不触 OS 能力探测）：
// exec/endpoint 形态、回环绑定、正则、probes、groups。
// 返回 nil = 配置合法（能力探测由 Runtime 在启动时另行执行）。
func (e *Exporter) Validate(g *Globals) *UnsupportedReason {
	if e.Name == "" {
		return &UnsupportedReason{ReasonConfigInvalid, "exporter name is empty"}
	}
	if (e.Exec == nil) == (e.Endpoint == "") {
		return &UnsupportedReason{ReasonConfigInvalid, "exactly one of exec/endpoint is required"}
	}
	if e.Endpoint != "" {
		if _, err := ValidateLoopbackURL(e.Endpoint); err != nil {
			if _, ok := err.(*LoopbackError); ok {
				return &UnsupportedReason{ReasonEndpointNotLoopback, err.Error()}
			}
			return &UnsupportedReason{ReasonConfigInvalid, err.Error()}
		}
	} else {
		// exec 型：强制校验子进程仅监听回环（黑名单式 + 缺省 fail-closed）。
		if e.Port <= 0 || e.Port > 65535 {
			return &UnsupportedReason{ReasonConfigInvalid, fmt.Sprintf("exec exporter %q needs a valid scrape port", e.Name)}
		}
		if err := ValidateListenArgs(e.Exec.Args); err != nil {
			var unv *UnverifiableError
			if errors.As(err, &unv) {
				return &UnsupportedReason{ReasonListenUnverifiable, err.Error()}
			}
			return &UnsupportedReason{ReasonListenNotLoopback, err.Error()}
		}
		ports, _ := ExtractListenPorts(e.Exec.Args)
		for _, p := range ports {
			if p != e.Port {
				return &UnsupportedReason{ReasonListenPortMismatch,
					fmt.Sprintf("--web.listen-address port %d != configured port %d", p, e.Port)}
			}
		}
	}
	if _, err := NewPolicy(e.MetricAllow, e.MetricDeny, e.LabelDeny, e.MaxSeries); err != nil {
		return &UnsupportedReason{ReasonBadMetricFilter, err.Error()}
	}
	targets := 0
	for _, p := range e.Probes {
		if p.Target == "" || p.Module == "" {
			return &UnsupportedReason{ReasonBadProbeConfig, "probe needs non-empty target and module"}
		}
		targets++
	}
	if targets > MaxProbeTargets {
		return &UnsupportedReason{ReasonBadProbeConfig,
			fmt.Sprintf("probe targets %d > limit %d", targets, MaxProbeTargets)}
	}
	if e.RequireGroups && len(e.Groups) == 0 {
		return &UnsupportedReason{ReasonGroupsEmpty,
			"groups must be explicitly configured (default empty -> unsupported, #101 D1)"}
	}
	return nil
}

// ScrapeURL 计算实际抓取 URL：endpoint 型 = endpoint(去尾/) + scrape_path；
// exec 型 = http://127.0.0.1:<port> + scrape_path。调用方保证已通过 Validate。
func (e *Exporter) ScrapeURL() string {
	if e.Endpoint != "" {
		return strings.TrimRight(e.Endpoint, "/") + e.ScrapePath
	}
	return fmt.Sprintf("http://127.0.0.1:%d%s", e.Port, e.ScrapePath)
}

// BaseURL 返回 endpoint 型的 base URL（拨测 /probe 拼接用）。
func (e *Exporter) BaseURL() string {
	if e.Endpoint != "" {
		return strings.TrimRight(e.Endpoint, "/")
	}
	return fmt.Sprintf("http://127.0.0.1:%d", e.Port)
}

// compileRegexes 把正则列表编译为 compiled 列表（空列表返回 nil）。
func compileRegexes(patterns []string) ([]*regexp.Regexp, error) {
	if len(patterns) == 0 {
		return nil, nil
	}
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("bad regexp %q: %w", p, err)
		}
		out = append(out, re)
	}
	return out, nil
}
