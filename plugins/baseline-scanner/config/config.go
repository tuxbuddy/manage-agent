// Package config 是 baseline-scanner 插件的配置模型（安全防护 epic 一期，
// TuxBuddy#35 / manage-agent#126）。
//
// 配置来源两种形态：
//   - agent daemon 插件：MANAGE_PLUGIN_CONFIG 指向插件清单
//     （<plugins_conf_dir>/baseline_scanner.yaml），扫描配置在顶层
//     baseline_scanner: 段下，清单其它字段由 agent 消费；
//   - 独立/本地调试：工作目录 baseline_scanner.conf.yml，形态相同。
//
// 双层开关（照 #79 PSI 门控）：清单 enable: false = agent 不拉起插件；
// baseline_scanner.enabled: false = 拉起后也不执行扫描、不外呼。
//
// 插件名（推送通道 Name）固定 baseline-scanner——与控制面 plugindata
// service 对 data_type=45 的插件名校验逐字一致（vuln-scanner 的
// vuln_scanner/vuln-scanner 拼写分裂是存量教训，见 #126 备注）。
package config

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config 是插件清单 + 扫描配置的解析结果。
type Config struct {
	// Name 是清单 name 字段（推送通道的插件名，协议帧 64 字节上限内；
	// 固定 baseline-scanner，与控制面校验一致）。
	Name string `yaml:"name"`
	// BaselineScanner 是顶层 baseline_scanner: 段（扫描行为配置）。
	BaselineScanner BaselineScannerConfig `yaml:"baseline_scanner"`
}

// BaselineScannerConfig 扫描行为配置。
type BaselineScannerConfig struct {
	// Enabled 内层功能开关（**默认 false**）：关闭时不执行扫描引擎、
	// 不推送发现。
	Enabled bool `yaml:"enabled"`
	// Engine 引擎选择（D1 决策）：auto（默认）= oscap+SSG 优先、Lynis
	// 兜底；oscap/lynis = 显式钉死（探测失败 → 结构化 unsupported，
	// 不静默换引擎）。
	Engine string `yaml:"engine"`
	// ScanProfiles oscap 评估 profile 候选（按序试跑，首个可用者胜出）；
	// 空 → 内置 CIS 候选序列（cis / cis_level1_server / common）。
	ScanProfiles []string `yaml:"scan_profiles"`
	// OscapPath oscap 二进制路径（发行版包 openscap-scanner 提供）。
	OscapPath string `yaml:"oscap_path"`
	// SSGDatastream 显式指定 SSG datastream 路径（ssg-*-ds.xml）；空 =
	// 按 /etc/os-release 自动映射 + glob 兜底。指定后只认该文件。
	SSGDatastream string `yaml:"ssg_datastream"`
	// LynisPath Lynis 可执行路径（scripts/fetch-lynis.sh 锁版本捆绑落位；
	// 缺席 → 引擎不可用）。
	LynisPath string `yaml:"lynis_path"`
	// CacheDir 扫描产物目录（oscap results XML / lynis report 落位）。
	CacheDir string `yaml:"cache_dir"`
	// TimeoutSec 单引擎一轮扫描超时（秒）；0 → 缺省 1800（oscap 全量
	// CIS 评估可达 10-30 分钟）。
	TimeoutSec int `yaml:"timeout_sec"`
	// MaxFindingsPerScan 单轮发现上限（0 → 缺省 1000，与控制面
	// plugindata 解码上限一致）；触顶截断并在日志标注。
	MaxFindingsPerScan int `yaml:"max_findings_per_scan"`
}

// 缺省值。
const (
	DefaultOscapPath   = "/usr/bin/oscap"
	DefaultLynisPath   = "/opt/manage-agent/plugins/baseline_scanner/lynis/lynis"
	DefaultCacheDir    = "/opt/manage-agent/plugins/baseline_scanner/cache"
	DefaultTimeoutSec  = 1800
	DefaultMaxFindings = 1000
)

// DefaultName 是推送通道插件名（与控制面校验逐字一致）。
const DefaultName = "baseline-scanner"

// Load 读取配置文件（MANAGE_PLUGIN_CONFIG 优先，回落工作目录
// baseline_scanner.conf.yml），解析并补缺省。
func Load() (*Config, error) {
	path := os.Getenv("MANAGE_PLUGIN_CONFIG")
	if path == "" {
		path = "baseline_scanner.conf.yml"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.applyDefaults()
	return &cfg, nil
}

func (c *Config) applyDefaults() {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		c.Name = DefaultName
	}
	v := &c.BaselineScanner
	if strings.TrimSpace(v.Engine) == "" {
		v.Engine = "auto"
	}
	v.Engine = strings.ToLower(strings.TrimSpace(v.Engine))
	if strings.TrimSpace(v.OscapPath) == "" {
		v.OscapPath = DefaultOscapPath
	}
	if strings.TrimSpace(v.LynisPath) == "" {
		v.LynisPath = DefaultLynisPath
	}
	if strings.TrimSpace(v.CacheDir) == "" {
		v.CacheDir = DefaultCacheDir
	}
	if v.TimeoutSec <= 0 {
		v.TimeoutSec = DefaultTimeoutSec
	}
	if v.MaxFindingsPerScan <= 0 {
		v.MaxFindingsPerScan = DefaultMaxFindings
	}
	profiles := v.ScanProfiles[:0]
	for _, p := range v.ScanProfiles {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			profiles = append(profiles, trimmed)
		}
	}
	v.ScanProfiles = profiles
}

// Validate 独立于 Enabled 的硬校验（engine 白名单——拼错的引擎名不该静默
// 落 auto；扫描根/profile 无强约束，引擎缺席在运行期结构化 unsupported）。
func (c *Config) Validate() error {
	switch c.BaselineScanner.Engine {
	case "auto", "oscap", "lynis":
	default:
		return fmt.Errorf("baseline_scanner.engine 必须是 auto|oscap|lynis，当前 %q", c.BaselineScanner.Engine)
	}
	return nil
}
