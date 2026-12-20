// Package config 是 vuln-scanner 插件的配置模型（TuxBuddy#32 分期 4，
// manage-agent#123）。
//
// 配置来源两种形态：
//   - agent daemon 插件：MANAGE_PLUGIN_CONFIG 指向插件清单
//     （<plugins_conf_dir>/vuln_scanner.yaml），扫描配置在顶层
//     vuln_scanner: 段下，清单其它字段由 agent 消费；
//   - 独立/本地调试：工作目录 vuln_scanner.conf.yml，形态相同。
//
// 双层开关（照 #79 PSI 门控）：清单 enable: false = agent 不拉起插件；
// vuln_scanner.enabled: false = 拉起后也不执行扫描、不外呼。
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config 是插件清单 + 扫描配置的解析结果。
type Config struct {
	// Name 是清单 name 字段（推送通道的插件名，协议帧 64 字节上限内）。
	Name string `yaml:"name"`
	// VulnScanner 是顶层 vuln_scanner: 段（扫描行为配置）。
	VulnScanner VulnScannerConfig `yaml:"vuln_scanner"`
}

// VulnScannerConfig 扫描行为配置。
type VulnScannerConfig struct {
	// Enabled 内层功能开关（**默认 false**）：关闭时不执行 trivy、不外呼
	// 漏洞库、不推送发现。
	Enabled bool `yaml:"enabled"`
	// ScanRoots 显式声明扫描根目录（D3 决策：配置显式而非自动发现，避免
	// 全盘扫描）。每个根内含语言依赖清单（go.sum/package-lock.json/
	// requirements.txt 等）。
	ScanRoots []string `yaml:"scan_roots"`
	// TrivyPath 是 trivy 二进制路径（fetch-trivy.sh 固定版本落位；
	// 缺席 → 结构化 unsupported，不伪造扫描）。
	TrivyPath string `yaml:"trivy_path"`
	// CacheDir 是 trivy 漏洞库缓存目录（DB 刷新与扫描共用）。
	CacheDir string `yaml:"cache_dir"`
	// DBRefreshHours 漏洞库刷新周期（小时）；0 → 缺省 24。到期后下一次
	// 扫描先尝试刷新（需外网），失败且已有缓存则用旧库继续并记日志。
	DBRefreshHours int `yaml:"db_refresh_hours"`
	// TimeoutSec 单个扫描根的 trivy 执行超时（秒）；0 → 缺省 600。
	TimeoutSec int `yaml:"timeout_sec"`
	// MaxFindingsPerScan 单根发现上限（0 → 缺省 2000，与控制面
	// plugindata 解码上限一致）；触顶截断并在日志标注。
	MaxFindingsPerScan int `yaml:"max_findings_per_scan"`
}

// 缺省值。
const (
	DefaultTrivyPath      = "/opt/manage-agent/plugins/vuln_scanner/trivy"
	DefaultCacheDir       = "/opt/manage-agent/plugins/vuln_scanner/cache"
	DefaultDBRefreshHours = 24
	DefaultTimeoutSec     = 600
	DefaultMaxFindings    = 2000
)

// Load 读取配置文件（MANAGE_PLUGIN_CONFIG 优先，回落工作目录
// vuln_scanner.conf.yml），解析并补缺省。
func Load() (*Config, error) {
	path := os.Getenv("MANAGE_PLUGIN_CONFIG")
	if path == "" {
		path = "vuln_scanner.conf.yml"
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

// DefaultName 是推送通道插件名（与控制面 data_type=44 校验 `vuln-scanner`
// 逐字一致；此前缺省名 vuln_scanner 与校验拼写分裂，运行期 ingest 400）。
const DefaultName = "vuln-scanner"

func (c *Config) applyDefaults() {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		c.Name = DefaultName
	}
	v := &c.VulnScanner
	if strings.TrimSpace(v.TrivyPath) == "" {
		v.TrivyPath = DefaultTrivyPath
	}
	if strings.TrimSpace(v.CacheDir) == "" {
		v.CacheDir = DefaultCacheDir
	}
	if v.DBRefreshHours <= 0 {
		v.DBRefreshHours = DefaultDBRefreshHours
	}
	if v.TimeoutSec <= 0 {
		v.TimeoutSec = DefaultTimeoutSec
	}
	if v.MaxFindingsPerScan <= 0 {
		v.MaxFindingsPerScan = DefaultMaxFindings
	}
	roots := v.ScanRoots[:0]
	for _, root := range v.ScanRoots {
		if trimmed := strings.TrimSpace(root); trimmed != "" {
			roots = append(roots, trimmed)
		}
	}
	v.ScanRoots = roots
}

// Validate 独立于 Enabled 的硬校验：开启但没声明扫描根时给出明确错误。
func (c *Config) Validate() error {
	if !c.VulnScanner.Enabled {
		return nil
	}
	if len(c.VulnScanner.ScanRoots) == 0 {
		return fmt.Errorf("vuln_scanner.enabled=true 但 scan_roots 为空（显式声明扫描根，不做自动全盘发现）")
	}
	for _, root := range c.VulnScanner.ScanRoots {
		if !filepath.IsAbs(root) {
			return fmt.Errorf("scan_roots 必须是绝对路径: %s", root)
		}
	}
	return nil
}
