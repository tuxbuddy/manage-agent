package config

import (
	"gopkg.in/yaml.v3"
	"os"
)

// AppConfig 应用配置结构
type AppConfig struct {
	App struct {
		TickInterval int    `yaml:"tick_interval"` // 采集间隔（秒）
		PushInterval int    `yaml:"push_interval"` // 推送间隔（秒）
		LogLevel     string `yaml:"log_level"`     // 日志级别
	} `yaml:"app"`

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
			Interval int `yaml:"interval"` // 磁盘利用率采集间隔
		} `yaml:"util"`
	} `yaml:"disk"`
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

	return &cfg, nil
}
