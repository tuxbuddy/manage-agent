package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ekitconfig "github.com/oekit/core/config"
)

const exampleConfigPath = "../../etc/config.yaml.example"

// unsetEnv 临时移除环境变量并在测试结束后恢复，用于验证 ${VAR:default}
// 的「变量未设置」分支（oekit 对已设置但为空的值是 fail-closed 拒载）。
func unsetEnv(t *testing.T, key string) {
	t.Helper()
	old, ok := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("unset %s: %v", key, err)
	}
	t.Cleanup(func() {
		if ok {
			_ = os.Setenv(key, old)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

// TestParseOekitEnvExpansionAndDefaults 验证 Parse 走 oekit 解码线后：
//   - ${VAR} 与 ${VAR:default} 占位符展开；
//   - YAML 显式值覆盖 DefaultConfig() 预填的缺省值；
//   - 未声明的字段仍保留 DefaultConfig() 缺省值。
func TestParseOekitEnvExpansionAndDefaults(t *testing.T) {
	t.Setenv("MANAGE_AGENT_CP_URL", "https://cp.example.com:18081")
	t.Setenv("MANAGE_AGENT_HEARTBEAT", "45")
	t.Setenv("MANAGE_AGENT_TOKEN", "secret-token")
	unsetEnv(t, "MANAGE_AGENT_ISSUER")

	raw := `
heartbeat_interval_sec: ${MANAGE_AGENT_HEARTBEAT}
data_dir: /tmp/agent-data
control_plane:
  base_url: ${MANAGE_AGENT_CP_URL}
  register_token: ${MANAGE_AGENT_TOKEN}
  client_cert_issuer: ${MANAGE_AGENT_ISSUER:issuer-default}
`
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.HeartbeatInterval != 45 {
		t.Errorf("HeartbeatInterval = %d, want 45 (env expanded)", cfg.HeartbeatInterval)
	}
	if cfg.DataDir != "/tmp/agent-data" {
		t.Errorf("DataDir = %q, want /tmp/agent-data", cfg.DataDir)
	}
	if cfg.ControlPlane.BaseURL != "https://cp.example.com:18081" {
		t.Errorf("BaseURL = %q, want env-expanded URL", cfg.ControlPlane.BaseURL)
	}
	if cfg.ControlPlane.RegisterToken != "secret-token" {
		t.Errorf("RegisterToken = %q, want secret-token", cfg.ControlPlane.RegisterToken)
	}
	if cfg.ControlPlane.ClientCertIssuer != "issuer-default" {
		t.Errorf("ClientCertIssuer = %q, want issuer-default", cfg.ControlPlane.ClientCertIssuer)
	}
	// 未在 YAML 声明的字段保持 DefaultConfig() 的缺省值。
	if cfg.CGroup.CPUPercent != 50 {
		t.Errorf("default CGroup.CPUPercent = %d, want 50", cfg.CGroup.CPUPercent)
	}
	if cfg.ControlPlane.CommandWorkers != 2 {
		t.Errorf("default CommandWorkers = %d, want 2", cfg.ControlPlane.CommandWorkers)
	}
	if !cfg.Metrics.Enabled {
		t.Error("default Metrics.Enabled = false, want true")
	}
	if !cfg.K8s.Enabled {
		t.Error("default K8s.Enabled = false, want true")
	}
}

// TestParseEnvExpansionStaysOptional 验证无占位符的旧配置行为不变：
// 文本原样解析，不误伤普通字符串（包括字面 ${...} 且变量未设置时）。
func TestParseEnvExpansionStaysOptional(t *testing.T) {
	unsetEnv(t, "MANAGE_AGENT_UNSET_LITERAL")
	cfg, err := Parse([]byte("control_plane:\n  register_token: ${MANAGE_AGENT_UNSET_LITERAL}\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.ControlPlane.RegisterToken != "${MANAGE_AGENT_UNSET_LITERAL}" {
		t.Errorf("RegisterToken = %q, want literal placeholder preserved",
			cfg.ControlPlane.RegisterToken)
	}
}

// TestParseRefusesCorruptingEnvValue 验证 oekit 对会让 YAML 静默损坏的
// 环境变量值 fail-closed（例如含换行），并保留 parse config 前缀。
func TestParseRefusesCorruptingEnvValue(t *testing.T) {
	t.Setenv("MANAGE_AGENT_SECRET", "line1\nline2")
	_, err := Parse([]byte("control_plane:\n  register_token: ${MANAGE_AGENT_SECRET}\n"))
	if err == nil {
		t.Fatal("expected error for env value containing newline, got nil")
	}
	if !errors.Is(err, ekitconfig.ErrEnvExpand) {
		t.Errorf("error must wrap ErrEnvExpand, got: %v", err)
	}
	if !strings.Contains(err.Error(), "parse config") {
		t.Errorf("error should keep parse config prefix, got: %v", err)
	}
}

// TestEtcConfigExampleLoadsWithOekit 验证 etc/config.yaml.example 可被
// oekit 加载（DefaultConfig 缺省值 + YAML 覆盖），并守护示例键面：
// 严格模式下不得出现未知键。
func TestEtcConfigExampleLoadsWithOekit(t *testing.T) {
	if _, err := os.Stat(exampleConfigPath); err != nil {
		t.Fatalf("config example missing: %v", err)
	}

	cfg, err := Load(exampleConfigPath)
	if err != nil {
		t.Fatalf("Load(%s): %v", exampleConfigPath, err)
	}
	if cfg.HeartbeatInterval != 60 {
		t.Errorf("HeartbeatInterval = %d, want 60", cfg.HeartbeatInterval)
	}
	if cfg.DataDir != "/opt/manage-agent/data" {
		t.Errorf("DataDir = %q, want /opt/manage-agent/data", cfg.DataDir)
	}
	if cfg.PluginsConfDir != "/opt/manage-agent/plugin-conf" {
		t.Errorf("PluginsConfDir = %q, want /opt/manage-agent/plugin-conf", cfg.PluginsConfDir)
	}
	if cfg.CGroup.CPUPercent != 50 || cfg.CGroup.MemoryMB != 256 {
		t.Errorf("CGroup = %+v, want cpu=50/mem=256", cfg.CGroup)
	}
	if len(cfg.Policy.DenyCommands) == 0 {
		t.Error("Policy.DenyCommands empty, example not decoded")
	}
	if cfg.ControlPlane.BaseURL != "https://manage.example.com:18081" {
		t.Errorf("ControlPlane.BaseURL = %q", cfg.ControlPlane.BaseURL)
	}
	if cfg.ControlPlane.TerminalIdlePollIntervalMs != 2000 {
		t.Errorf("TerminalIdlePollIntervalMs = %d, want 2000",
			cfg.ControlPlane.TerminalIdlePollIntervalMs)
	}
	if !cfg.ControlPlane.Outbox.Enable {
		t.Error("ControlPlane.Outbox.Enable = false, want true")
	}
	if cfg.Metrics.Listen != "127.0.0.1:19714" || !cfg.Metrics.Host {
		t.Errorf("Metrics = %+v, want default listen/host from example", cfg.Metrics)
	}
	if cfg.SelfUpdate.PollIntervalSec != 3600 || cfg.SelfUpdate.MaxBootAttempts != 2 {
		t.Errorf("SelfUpdate = %+v, want poll=3600/max_boot=2", cfg.SelfUpdate)
	}
	if cfg.Persistence.TelemetrySpool.MaxEntries != 50000 ||
		cfg.Persistence.WatermarkPercent != 80 {
		t.Errorf("Persistence = %+v, want telemetry max_entries=50000/watermark=80",
			cfg.Persistence)
	}
	// example 未声明 k8s 节，DefaultConfig 的缺省值必须保留。
	if !cfg.K8s.Enabled {
		t.Error("K8s.Enabled = false, want default true preserved")
	}

	// 严格模式守护示例键面：拼错/已下线的键会在此处直接暴露。
	strictCfg := DefaultConfig()
	if err := ekitconfig.LoadFile(exampleConfigPath, strictCfg, ekitconfig.WithStrict()); err != nil {
		t.Fatalf("etc/config.yaml.example failed strict mode: %v", err)
	}
}

// TestLoadExpandsEnvPlaceholders 验证 Load 经 oekit LoadFile 同样展开
// ${VAR} 占位符并保留缺省值。
func TestLoadExpandsEnvPlaceholders(t *testing.T) {
	t.Setenv("MANAGE_AGENT_CP_URL", "https://cp.example.com:18081")
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(`
control_plane:
  base_url: ${MANAGE_AGENT_CP_URL}
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ControlPlane.BaseURL != "https://cp.example.com:18081" {
		t.Errorf("BaseURL = %q, want env-expanded URL", cfg.ControlPlane.BaseURL)
	}
	if cfg.CGroup.CPUPercent != 50 {
		t.Errorf("default CGroup.CPUPercent = %d, want 50 preserved",
			cfg.CGroup.CPUPercent)
	}
}

// TestLoadMissingFilePreservesReadErrorSemantics 验证缺失文件仍报 read config
// 错误且保留 os.ErrNotExist 链，而不是被当成空配置。
func TestLoadMissingFilePreservesReadErrorSemantics(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("error must wrap os.ErrNotExist, got: %v", err)
	}
	if !strings.Contains(err.Error(), "read config") {
		t.Errorf("error should keep read config prefix, got: %v", err)
	}
}

// TestParseAndLoadInvalidYAMLKeepParseErrorSemantics 验证语法错误保留
// parse config 文案与 oekit ErrParse 分类哨兵。
func TestParseAndLoadInvalidYAMLKeepParseErrorSemantics(t *testing.T) {
	_, err := Parse([]byte("log: [broken\n"))
	if err == nil {
		t.Fatal("Parse: expected error, got nil")
	}
	if !errors.Is(err, ekitconfig.ErrParse) {
		t.Errorf("Parse error must wrap ErrParse, got: %v", err)
	}
	if !strings.Contains(err.Error(), "parse config:") {
		t.Errorf("Parse error should keep parse config prefix, got: %v", err)
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("log: [broken\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	_, err = Load(path)
	if err == nil {
		t.Fatal("Load: expected error, got nil")
	}
	if !errors.Is(err, ekitconfig.ErrParse) {
		t.Errorf("Load error must wrap ErrParse, got: %v", err)
	}
	if !strings.HasPrefix(err.Error(), "parse config:") {
		t.Errorf("Load error should keep parse config prefix, got: %v", err)
	}
}
