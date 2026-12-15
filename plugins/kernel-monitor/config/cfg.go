package config

import (
	"os"
	"regexp"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/logger"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
	"gopkg.in/yaml.v3"
)

// AppConfig 是 kernel-monitor 插件的配置结构（manage-agent#70/#72）。
//
// 各采集器 interval <= 0 表示关闭；缺省值在 NewAppConfig 里补齐。
// filters 是逐采集器的字段 include/exclude 正则过滤（#76）：key 为采集器名
//（vmstat/memory_events/sockstat/netstat），匹配的是**源文件里的字段名**
//（如 vmstat 的 nr_free_pages、netstat 的 ActiveOpens、sockstat 的 tcp.mem）。
type AppConfig struct {
	App struct {
		TickInterval int    `yaml:"tick_interval"` // 采集间隔（秒）
		PushInterval int    `yaml:"push_interval"` // 推送间隔（秒）
		LogLevel     string `yaml:"log_level"`     // 日志级别
	} `yaml:"app"`

	// Kernel 内核内存压力面（#70）。
	Kernel struct {
		Vmstat struct {
			Interval int `yaml:"interval"` // /proc/vmstat 采集间隔（秒）
		} `yaml:"vmstat"`
		Buddyinfo struct {
			Interval int `yaml:"interval"` // /proc/buddyinfo 采集间隔（秒）
		} `yaml:"buddyinfo"`
		MemoryEvents struct {
			Interval int `yaml:"interval"` // cgroup memory.events 采集间隔（秒）
		} `yaml:"memory_events"`
	} `yaml:"kernel"`

	// Net 内核网络压力面（#70）。
	Net struct {
		Sockstat struct {
			Interval int `yaml:"interval"` // /proc/net/sockstat 采集间隔（秒）
		} `yaml:"sockstat"`
		Netstat struct {
			Interval int `yaml:"interval"` // /proc/net/netstat 采集间隔（秒）
		} `yaml:"netstat"`
		TcpMemory struct {
			Interval int `yaml:"interval"` // TCP 内存水位采集间隔（秒）
		} `yaml:"tcp_memory"`
	} `yaml:"net"`

	// IO cgroup io 控制面（#72：io.max 限速参数 / io.stat 计数 / io.cost 成本信号）。
	IO struct {
		Interval int `yaml:"interval"` // 采集间隔（秒）；<=0 关闭
		// TopK 单轮发射的 cgroup 上限（按 io 活跃度降序截断，0 → 包内默认 16）：
		// cgroup 标签基数的硬上限，与 #69 归属引擎未接入前的基数纪律一致。
		TopK int `yaml:"top_k"`
		// MaxGroups 单轮扫描的 cgroup 目录上限（0 → 包内默认 512）。
		MaxGroups int `yaml:"max_groups"`
	} `yaml:"io"`

	// Pressure PSI 压力失速面（#79）：/proc/pressure/{cpu,memory,io} 的
	// some/full × avg10/avg300/avg_total。**独立 enabled 开关，默认 false**：
	// 采集本身开销极低，但全节点开启会让控制面指标序列 +15/节点（cpu 无
	// full 行，全集 15 项）——基数增量是运维决策而非采集器决策，故不随
	// 插件默认出数；enabled=true 且 interval>0 才注册任务。
	Pressure struct {
		Enabled  bool `yaml:"enabled"`  // 默认 false；显式开启
		Interval int  `yaml:"interval"` // 采集间隔（秒）
	} `yaml:"pressure"`

	// Filters 逐采集器字段过滤（#76），缺省不过滤（各采集器自带默认白名单
	// 的见各自 New 构造函数：配置 included 覆盖默认白名单，excluded 叠加）。
	Filters map[string]matcher.FilterSpec `yaml:"filters"`
}

// 包内默认值。
const (
	DefaultTickInterval = 10 // 采集 tick 缺省 10s
	DefaultPushInterval = 60 // 推送缺省 60s
	DefaultIOTopK       = 16 // io 面单轮 cgroup 发射上限
	DefaultIOMaxGroups  = 512

	// DefaultPressureInterval 是 PSI 开启时的缺省采集间隔（#79）：
	// 仅在 pressure.enabled=true 且未配置 interval 时生效。
	DefaultPressureInterval = 10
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
		cfg.App.TickInterval = DefaultTickInterval
	}
	if cfg.App.PushInterval == 0 {
		cfg.App.PushInterval = DefaultPushInterval
	}
	if cfg.IO.TopK <= 0 {
		cfg.IO.TopK = DefaultIOTopK
	}
	if cfg.IO.MaxGroups <= 0 {
		cfg.IO.MaxGroups = DefaultIOMaxGroups
	}
	if cfg.Pressure.Enabled && cfg.Pressure.Interval <= 0 {
		cfg.Pressure.Interval = DefaultPressureInterval
	}
	return &cfg, nil
}

// BuildFilter 构造某采集器的字段过滤器（#76）：
//   - 配置 included 为空时回落到采集器代码内的默认白名单（精简集先行，
//     全集显式配置开——`included: [".*"]`）。默认白名单是**精确字段名单**，
//     自动加 ^...$ 锚点（字段名作子串正则会误放行，如 nr_dirty 命中
//     nr_dirty_background_threshold）；配置自带的正则按原样使用（子串语义）；
//   - excluded 直接叠加（命中即拒绝，优先于 included）；
//   - 坏正则 fail-open：打日志、返回 nil（不裁剪），不打断采集。
func (c *AppConfig) BuildFilter(collector string, defaultInclude []string) *matcher.Filter {
	spec := c.Filters[collector]
	incl := spec.Included
	if len(incl) == 0 && len(defaultInclude) > 0 {
		incl = make([]string, 0, len(defaultInclude))
		for _, field := range defaultInclude {
			incl = append(incl, "^"+regexp.QuoteMeta(field)+"$")
		}
	}
	f, err := matcher.New(incl, spec.Excluded)
	if err != nil {
		logger.Error("Invalid filter config for %s: %v (collector runs unfiltered)", collector, err)
		return nil
	}
	if len(incl) == 0 && len(spec.Excluded) == 0 {
		return nil // 无白名单无黑名单：全放行
	}
	return f
}
