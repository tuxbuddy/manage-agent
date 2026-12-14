package config

import (
	"os"

	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"
	"gopkg.in/yaml.v3"
)

// AppConfig 应用配置结构
type AppConfig struct {
	App struct {
		TickInterval int    `yaml:"tick_interval"` // 采集间隔（秒）
		PushInterval int    `yaml:"push_interval"` // 推送间隔（秒）
		LogLevel     string `yaml:"log_level"`     // 日志级别
	} `yaml:"app"`

	// Filters 是逐采集器的指标名 include/exclude 正则过滤
	//（manage-agent#76 采集字段过滤器）。key 为采集任务名
	//（load_avg / cpu_usage / mem_info / net_flow / disk_df / disk_io_util），
	// value.included 非空即白名单模式；excluded 命中一律拒绝（优先于 included）。
	// 缺省不过滤——既有采集器行为不变；未配置的 key 等价不过滤。
	Filters map[string]matcher.FilterSpec `yaml:"filters"`

	Cpu struct {
		Usage struct {
			Interval int `yaml:"interval"` // CPU使用率采集间隔
		} `yaml:"usage"`
		LoadAvg struct {
			Interval int `yaml:"interval"` // 负载采集间隔
		} `yaml:"loadavg"`
	} `yaml:"cpu"`

	Mem struct {
		Usage struct {
			Interval int `yaml:"interval"` // 内存使用率采集间隔
		} `yaml:"usage"`
	} `yaml:"mem"`

	Net struct {
		Flow struct {
			Interval int `yaml:"interval"` // 网络流量采集间隔
		} `yaml:"flow"`
	} `yaml:"net"`

	Disk struct {
		Usage struct {
			Interval int `yaml:"interval"` // 磁盘使用率采集间隔
		} `yaml:"usage"`
		Util struct {
			Interval int `yaml:"interval"` // 磁盘IO采集间隔
		} `yaml:"util"`
	} `yaml:"disk"`

	// Cgroup cgroup 观测面（manage-service#47 节流证据）。
	Cgroup struct {
		Throttle struct {
			// Interval 节流证据采集间隔（秒）；缺省 60，负值显式关闭。
			Interval int `yaml:"interval"`
			// TopK 单轮发射的节流 cgroup 条数上限（0 → 包内默认 16）。
			TopK int `yaml:"top_k"`
			// MaxGroups 单轮扫描的 cgroup 目录上限（0 → 包内默认 512）。
			MaxGroups int `yaml:"max_groups"`
		} `yaml:"throttle"`
	} `yaml:"cgroup"`

	// Container 容器维度指标（manage-agent#69：cgroup/netns 归属）。
	Container struct {
		// Interval 采集间隔（秒）；缺省 60，负值显式关闭。
		Interval int `yaml:"interval"`
		// TopK 每族（cpu/mem/net）发射的容器 Top-K 上限（0 → 包内默认 16）。
		TopK int `yaml:"top_k"`
		// MaxGroups 单轮扫描的 cgroup 目录上限（0 → 包内默认 512）。
		MaxGroups int `yaml:"max_groups"`
		// MaxDepth 扫描深度上限（0 → 包内默认 8）。
		MaxDepth int `yaml:"max_depth"`
		// MaxIfaces 每容器发射的网络接口上限（0 → 包内默认 4）。
		MaxIfaces int `yaml:"max_ifaces"`
	} `yaml:"container"`
}

// NewAppConfig 从配置文件创建配置对象
func NewAppConfig(path string) (*AppConfig, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var cfg AppConfig
	err = yaml.Unmarshal(content, &cfg)
	if err != nil {
		return nil, err
	}

	// 设置默认值
	if cfg.App.TickInterval == 0 {
		cfg.App.TickInterval = 10
	}
	if cfg.App.PushInterval == 0 {
		cfg.App.PushInterval = 60
	}
	// 节流证据面（manage-service#47）缺省开启：60s 一轮；负值为显式关闭
	//（0 无法与「配置文件缺该段」区分，按缺省处理，关闭用负值）。
	if cfg.Cgroup.Throttle.Interval == 0 {
		cfg.Cgroup.Throttle.Interval = 60
	}
	// 容器维度指标（manage-agent#69）缺省开启：60s 一轮（序列放大受
	// Top-K 等上限约束）；关闭同样用负值。
	if cfg.Container.Interval == 0 {
		cfg.Container.Interval = 60
	}

	return &cfg, nil
}
