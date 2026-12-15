// Package config 是 kmsg-monitor 插件的配置结构（manage-agent#89）。
//
// 核心开关 kmsg_rules.enabled **默认 false**：未开启不打开 /dev/kmsg、
// 不起扫描循环，零开销零序列；开启后按 interval 周期做「追尾扫描 +
// 规则匹配」，事件先过每规则冷却去重与单轮上限保护。
package config

import (
	"os"

	"gopkg.in/yaml.v3"
)

// RuleSpec 是规则集 overrides 的 yml 项（name/pattern/severity；语义见
// rules.Spec）。rules 列表非空时**整体替换**内置默认集（全集显式开），
// 可借此裁掉不需要的模式或追加站点自定义模式。
type RuleSpec struct {
	Name     string `yaml:"name"`
	Pattern  string `yaml:"pattern"`
	Severity string `yaml:"severity"` // warn | critical（空按 warn）
}

// AppConfig 是 kmsg-monitor 配置。
type AppConfig struct {
	App struct {
		TickInterval int    `yaml:"tick_interval"` // 采集 tick（秒）
		PushInterval int    `yaml:"push_interval"` // 推送间隔（秒）
		LogLevel     string `yaml:"log_level"`     // 日志级别
	} `yaml:"app"`

	// KmsgRules 内核日志规则监测面（#89）。
	KmsgRules struct {
		// Enabled 总开关，**默认 false**（显式开启）：未开启零开销。
		Enabled bool `yaml:"enabled"`
		// Interval 扫描间隔（秒）；开启且缺省 10。
		Interval int `yaml:"interval"`
		// Lookback 回溯窗口（秒，按 /proc/uptime 同源时钟换算 cutoff）；
		// 缺省 600。窗口内重复命中靠每规则冷却去重。
		Lookback int `yaml:"lookback"`
		// Cooldown 每规则冷却窗口（秒）；缺省 300（窗口内同规则只发第一条）。
		Cooldown int `yaml:"cooldown"`
		// MaxEvents 单轮发射事件上限（限速保护）；缺省 16，超出计入
		// round_overflow_total。
		MaxEvents int `yaml:"max_events"`
		// MaxRecords 单轮扫描记录上限（0 → 共享包缺省 65536）。
		MaxRecords int `yaml:"max_records"`
		// MaxBytes 单轮扫描字节上限（0 → 共享包缺省 8MiB）。
		MaxBytes int `yaml:"max_bytes"`
		// Rules 规则集 overrides：非空即整体替换内置默认集。
		Rules []RuleSpec `yaml:"rules"`
	} `yaml:"kmsg_rules"`
}

// 包内缺省值（仅 enabled=true 时生效）。
const (
	// DefaultScanInterval 是 kmsg_rules 开启且未配置 interval 时的扫描
	// 间隔（秒）：追尾扫描一轮是一次有界缓冲读取，10s 与 kernel-monitor
	// tick 同量级。
	DefaultScanInterval = 10
	// DefaultLookback 是回溯窗口（秒）：kmsg 环形缓冲靠 read 消费，每轮
	// 从缓冲区头重读；窗口过长会放大重复处理量，10 分钟覆盖常见发现延迟。
	DefaultLookback = 600
	// DefaultCooldown 是每规则冷却窗口（秒）：5 分钟内同规则不重复发
	//（对齐 disk-health 冷却纪律量级）。
	DefaultCooldown = 300
	// DefaultMaxEvents 是单轮发射事件上限：日志风暴场景的限速保护。
	DefaultMaxEvents = 16
	// MaxUnsupportedRounds 是 /dev/kmsg 连续不可读的容忍轮数：超过即挂起
	// 扫描（结构化 unsupported 后不空转；重启进程才会重试）。
	MaxUnsupportedRounds = 3
)

// NewAppConfig 从配置文件创建配置对象并补齐缺省值。
func NewAppConfig(path string) (*AppConfig, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg AppConfig
	if err := yaml.Unmarshal(content, &cfg); err != nil {
		return nil, err
	}

	if cfg.App.TickInterval == 0 {
		cfg.App.TickInterval = 10
	}
	if cfg.App.PushInterval == 0 {
		cfg.App.PushInterval = 60
	}
	// kmsg_rules 缺省仅在开启时生效（默认关：零开销）。
	if cfg.KmsgRules.Enabled {
		if cfg.KmsgRules.Interval <= 0 {
			cfg.KmsgRules.Interval = DefaultScanInterval
		}
		if cfg.KmsgRules.Lookback <= 0 {
			cfg.KmsgRules.Lookback = DefaultLookback
		}
		if cfg.KmsgRules.Cooldown <= 0 {
			cfg.KmsgRules.Cooldown = DefaultCooldown
		}
		if cfg.KmsgRules.MaxEvents <= 0 {
			cfg.KmsgRules.MaxEvents = DefaultMaxEvents
		}
	}
	return &cfg, nil
}
