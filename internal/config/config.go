// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Config 持有 agent 的配置项。
type Config struct {
	GatewayAddrs      []string          `yaml:"gateway_addrs" json:"gateway_addrs,omitempty"`
	HeartbeatInterval int               `yaml:"heartbeat_interval_sec" json:"heartbeat_interval,omitempty"`
	DataDir           string            `yaml:"data_dir" json:"data_dir,omitempty"`
	CGroup            CGroupConfig      `yaml:"cgroup" json:"c_group"`
	Log               LogConfig         `yaml:"log" json:"log"`
	LargeData         LargeDataConfig   `yaml:"large_data" json:"large_data"`
	Collector         CollectorConfig   `yaml:"collector" json:"collector"`
	Fingerprint       FingerprintConfig `yaml:"fingerprint" json:"fingerprint"`
	Taskrunner        TaskrunnerConfig  `yaml:"taskrunner" json:"taskrunner"`
	PluginsConfDir    string            `yaml:"plugins_conf_dir" json:"plugins_conf_dir,omitempty"`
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
		GatewayAddrs:      []string{"127.0.0.1:8989"},
		HeartbeatInterval: 60,
		DataDir:           "/opt/ocm-agent/data",
		CGroup: CGroupConfig{
			Enabled:    false,
			CPUPercent: 50,
			MemoryMB:   256,
			CGroupPath: "/sys/fs/cgroup/ocm-agent",
		},
		Log: LogConfig{Level: "info", Output: "stdout"},
		LargeData: LargeDataConfig{
			// 这里的零值表示 "使用 DefaultLargeReporterConfig"；我们
			// 显式保留为零，以便用户 YAML 可以按字段覆盖。
			OngoingDBPath: "", // 为空时在运行时解析为 <DataDir>/ongoing.db
		},
	}
}

func Load(path string) (*Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return cfg, nil
}
