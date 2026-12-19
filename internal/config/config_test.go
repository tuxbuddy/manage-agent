package config

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

// yamlMarshal 是 Materialize 的等价物（测试内直接序列化当前配置）。
func yamlMarshal(cfg *Config) ([]byte, error) {
	return yaml.Marshal(cfg)
}

func TestAgentDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if len(cfg.GatewayAddrs) == 0 {
		t.Error("GatewayAddrs should not be empty")
	}
	if cfg.HeartbeatInterval != 60 {
		t.Errorf("HeartbeatInterval = %d, want 60", cfg.HeartbeatInterval)
	}
	if cfg.CGroup.CPUPercent != 50 {
		t.Errorf("CPUPercent = %d, want 50", cfg.CGroup.CPUPercent)
	}
}

func TestAgentLoadConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
gateway_addrs:
  - "203.0.113.1:8989"
  - "203.0.113.2:8989"
heartbeat_interval_sec: 30
data_dir: /tmp/test
cgroup:
  enabled: true
  cpu_percent: 25
  memory_mb: 128
log:
  level: debug
`
	os.WriteFile(path, []byte(content), 0644)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.GatewayAddrs) != 2 {
		t.Errorf("GatewayAddrs count = %d, want 2", len(cfg.GatewayAddrs))
	}
	if cfg.HeartbeatInterval != 30 {
		t.Errorf("HeartbeatInterval = %d, want 30", cfg.HeartbeatInterval)
	}
	if !cfg.CGroup.Enabled {
		t.Error("CGroup.Enabled should be true")
	}
	if cfg.CGroup.CPUPercent != 25 {
		t.Errorf("CPUPercent = %d, want 25", cfg.CGroup.CPUPercent)
	}
}

// TestAgentLoadConfig_Fingerprint 验证 YAML 中 `fingerprint.prefer_iface`
// 能被正确反序列化到 Config.Fingerprint.PreferIface。
func TestAgentLoadConfig_Fingerprint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
gateway_addrs:
  - "203.0.113.1:8989"
fingerprint:
  prefer_iface: "eth1"
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Fingerprint.PreferIface != "eth1" {
		t.Errorf("Fingerprint.PreferIface = %q, want %q",
			cfg.Fingerprint.PreferIface, "eth1")
	}
}

// TestAgentDefaultConfig_FingerprintZero 验证 DefaultConfig 中 Fingerprint
// 保持零值（空字符串表示"无偏好网卡"）。
func TestAgentDefaultConfig_FingerprintZero(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Fingerprint.PreferIface != "" {
		t.Errorf("default Fingerprint.PreferIface = %q, want empty",
			cfg.Fingerprint.PreferIface)
	}
}

// TestAgentDefaultConfig_TerminalPoll 验证 #115 的终端轮询缺省：
// 空闲轮询缺省 2000ms（空闲请求量降到 1/6.7）；长轮询缺省关闭；
// 显式置 terminal_idle_poll_interval_ms: 0 关闭自适应（沿用快间隔）。
func TestAgentDefaultConfig_TerminalPoll(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.ControlPlane.TerminalIdlePollIntervalMs != 2000 {
		t.Errorf("default TerminalIdlePollIntervalMs = %d, want 2000",
			cfg.ControlPlane.TerminalIdlePollIntervalMs)
	}
	if cfg.ControlPlane.TerminalLongPoll {
		t.Error("default TerminalLongPoll = true, want false")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
control_plane:
  terminal_idle_poll_interval_ms: 0
  terminal_long_poll: true
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.ControlPlane.TerminalIdlePollIntervalMs != 0 {
		t.Errorf("TerminalIdlePollIntervalMs = %d, want 0 (adaptive off)",
			loaded.ControlPlane.TerminalIdlePollIntervalMs)
	}
	if !loaded.ControlPlane.TerminalLongPoll {
		t.Error("TerminalLongPoll = false, want true")
	}
}

// TestAgentLoadConfig_Taskrunner 验证 YAML 中 `taskrunner.*` 字段能被
// 正确反序列化到 Config.Taskrunner，main.go 据此装配 WorkDirCleaner。
func TestAgentLoadConfig_Taskrunner(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
gateway_addrs:
  - "203.0.113.1:8989"
taskrunner:
  workdir_ttl_sec: 3600
  workdir_cleanup_interval_sec: 600
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Taskrunner.WorkDirTTLSec != 3600 {
		t.Errorf("Taskrunner.WorkDirTTLSec = %d, want 3600",
			cfg.Taskrunner.WorkDirTTLSec)
	}
	if cfg.Taskrunner.WorkDirCleanupIntervalSec != 600 {
		t.Errorf("Taskrunner.WorkDirCleanupIntervalSec = %d, want 600",
			cfg.Taskrunner.WorkDirCleanupIntervalSec)
	}
}

// TestAgentDefaultConfig_TaskrunnerZero 验证 DefaultConfig 中 Taskrunner
// 保持零值；零值会在 NewWorkDirCleaner 内部回退到 ttl=24h、interval=ttl/4。
func TestAgentDefaultConfig_TaskrunnerZero(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Taskrunner.WorkDirTTLSec != 0 {
		t.Errorf("default Taskrunner.WorkDirTTLSec = %d, want 0",
			cfg.Taskrunner.WorkDirTTLSec)
	}
	if cfg.Taskrunner.WorkDirCleanupIntervalSec != 0 {
		t.Errorf("default Taskrunner.WorkDirCleanupIntervalSec = %d, want 0",
			cfg.Taskrunner.WorkDirCleanupIntervalSec)
	}
}

// TestDefaultConfig_Persistence 验证 #42 统一容量口径的缺省值：
// ReportSpool 新增上限 10000 条 / 256MB、PendingQueue 保持历史 1000 条、
// telemetrySpool 走 legacy 回落、水位阈值 80%、补发限速 20 条/秒。
func TestDefaultConfig_Persistence(t *testing.T) {
	cfg := DefaultConfig()
	p := cfg.Persistence
	if p.ReportSpool.MaxEntries != 10000 {
		t.Errorf("ReportSpool.MaxEntries = %d, want 10000", p.ReportSpool.MaxEntries)
	}
	if p.ReportSpool.MaxBytes != 256<<20 {
		t.Errorf("ReportSpool.MaxBytes = %d, want %d", p.ReportSpool.MaxBytes, 256<<20)
	}
	if p.ReportSpool.RetainSec != 0 {
		t.Errorf("ReportSpool.RetainSec = %d, want 0 (不按时间淘汰)", p.ReportSpool.RetainSec)
	}
	if p.PendingQueue.MaxEntries != 1000 {
		t.Errorf("PendingQueue.MaxEntries = %d, want 1000 (历史硬编码)", p.PendingQueue.MaxEntries)
	}
	if p.PendingQueue.RetainSec != 0 {
		t.Errorf("PendingQueue.RetainSec = %d, want 0", p.PendingQueue.RetainSec)
	}
	if p.TelemetrySpool.MaxMB != 0 {
		t.Errorf("TelemetrySpool.MaxMB = %d, want 0 (回落 legacy)", p.TelemetrySpool.MaxMB)
	}
	// #119：条数上限缺省 50000（此前 0 = 不限），显式写 0 保持不限。
	if p.TelemetrySpool.MaxEntries != 50000 {
		t.Errorf("TelemetrySpool.MaxEntries = %d, want 50000", p.TelemetrySpool.MaxEntries)
	}
	if p.WatermarkPercent != 80 {
		t.Errorf("WatermarkPercent = %d, want 80", p.WatermarkPercent)
	}
	// 缺省回落链：persistence 未声明 → legacy → 256MB。
	if got := cfg.TelemetrySpoolMaxMB(); got != 256 {
		t.Errorf("TelemetrySpoolMaxMB() = %d, want 256", got)
	}
	if got := cfg.TelemetrySpoolMaxBytes(); got != 256<<20 {
		t.Errorf("TelemetrySpoolMaxBytes() = %d, want %d", got, 256<<20)
	}
}

// TestLoadConfig_Persistence 验证 YAML persistence 节的解析与优先级：
// 显式声明的 max_mb 覆盖 legacy 字段；未声明时 legacy 生效。
func TestLoadConfig_Persistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
gateway_addrs: ["127.0.0.1:8989"]
persistence:
  report_spool:
    max_entries: 500
    max_bytes: 1048576
    retain_sec: 3600
  pending_queue:
    max_entries: 200
    retain_sec: 600
  telemetry_spool:
    max_mb: 64
    max_entries: 5000
    retain_sec: 86400
  watermark_percent: 90
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	p := cfg.Persistence
	if p.ReportSpool.MaxEntries != 500 || p.ReportSpool.MaxBytes != 1048576 || p.ReportSpool.RetainSec != 3600 {
		t.Errorf("ReportSpool = %+v", p.ReportSpool)
	}
	if p.PendingQueue.MaxEntries != 200 || p.PendingQueue.RetainSec != 600 {
		t.Errorf("PendingQueue = %+v", p.PendingQueue)
	}
	if p.TelemetrySpool.MaxMB != 64 || p.TelemetrySpool.MaxEntries != 5000 ||
		p.TelemetrySpool.RetainSec != 86400 {
		t.Errorf("TelemetrySpool = %+v", p.TelemetrySpool)
	}
	if p.WatermarkPercent != 90 {
		t.Errorf("WatermarkPercent = %d, want 90", p.WatermarkPercent)
	}
	// 显式 persistence.max_mb 优先于 legacy 字段。
	cfg.ControlPlane.TelemetrySpoolMaxMB = 128
	if got := cfg.TelemetrySpoolMaxMB(); got != 64 {
		t.Errorf("TelemetrySpoolMaxMB() = %d, want 64 (persistence 优先)", got)
	}
}

// TestTelemetrySpoolMaxMB_LegacyFallback 验证 legacy 字段的回落语义
// （旧配置零改动继续生效）。
func TestTelemetrySpoolMaxMB_LegacyFallback(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ControlPlane.TelemetrySpoolMaxMB = 128
	if got := cfg.TelemetrySpoolMaxMB(); got != 128 {
		t.Errorf("legacy fallback = %d, want 128", got)
	}
	// persistence 显式声明覆盖 legacy。
	cfg.Persistence.TelemetrySpool.MaxMB = 32
	if got := cfg.TelemetrySpoolMaxMB(); got != 32 {
		t.Errorf("persistence override = %d, want 32", got)
	}
	// nil receiver 安全。
	var nilCfg *Config
	if got := nilCfg.TelemetrySpoolMaxMB(); got != 256 {
		t.Errorf("nil receiver = %d, want 256", got)
	}
}

// TestPersistence_RoundTrip 验证 persistence 节的规范化往返：Parse →
// Materialize 形态（yaml.Marshal）→ 再 Parse，版本号与字段值不变
// （#28 声明式对账依赖 CanonicalVersion 稳定）。
func TestPersistence_RoundTrip(t *testing.T) {
	yaml := `
gateway_addrs: ["127.0.0.1:8989"]
persistence:
  report_spool:
    max_entries: 500
    max_bytes: 1048576
    retain_sec: 60
  pending_queue:
    max_entries: 200
    retain_sec: 30
  telemetry_spool:
    max_mb: 64
    max_entries: 100
    retain_sec: 120
  watermark_percent: 85
`
	cfg1, err := Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	raw, err := yamlMarshal(cfg1)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	cfg2, err := Parse(raw)
	if err != nil {
		t.Fatalf("re-Parse: %v", err)
	}
	if v1, v2 := CanonicalVersion(cfg1), CanonicalVersion(cfg2); v1 != v2 {
		t.Fatalf("canonical version drifted: %s vs %s", v1, v2)
	}
	if cfg2.Persistence.ReportSpool.MaxEntries != 500 ||
		cfg2.Persistence.PendingQueue.MaxEntries != 200 ||
		cfg2.Persistence.WatermarkPercent != 85 {
		t.Fatalf("round-trip lost fields: %+v", cfg2.Persistence)
	}
}

// TestDefaultConfig_Edge 验证 #43 edge 节缺省：本地计划关闭、离线阈值 3、
// 补发限速 20 条/秒（persistence.telemetry_spool）。
func TestDefaultConfig_Edge(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Edge.Enabled {
		t.Error("Edge.Enabled should default to false")
	}
	if cfg.Edge.OfflineFailureThreshold != 3 {
		t.Errorf("OfflineFailureThreshold = %d, want 3", cfg.Edge.OfflineFailureThreshold)
	}
	if len(cfg.Edge.LocalPlans) != 0 {
		t.Errorf("LocalPlans = %v, want empty", cfg.Edge.LocalPlans)
	}
	if cfg.Persistence.TelemetrySpool.ReplayRatePerSec != 20 {
		t.Errorf("ReplayRatePerSec = %d, want 20", cfg.Persistence.TelemetrySpool.ReplayRatePerSec)
	}
}

// TestLoadConfig_Edge 验证 YAML edge 节的解析（本地计划字段齐全）。
func TestLoadConfig_Edge(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
gateway_addrs: ["127.0.0.1:8989"]
edge:
  enabled: true
  offline_failure_threshold: 5
  local_plans:
    - name: host-metrics
      kind: collect_metric
      interval_sec: 300
      enabled: true
    - name: diag
      kind: diag_snapshot
      interval_sec: 900
      enabled: false
      command: "df -h"
      timeout_sec: 15
persistence:
  telemetry_spool:
    replay_rate_per_sec: 5
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Edge.Enabled || cfg.Edge.OfflineFailureThreshold != 5 {
		t.Fatalf("edge = %+v", cfg.Edge)
	}
	if len(cfg.Edge.LocalPlans) != 2 {
		t.Fatalf("plans = %d, want 2", len(cfg.Edge.LocalPlans))
	}
	p0 := cfg.Edge.LocalPlans[0]
	if p0.Name != "host-metrics" || p0.Kind != "collect_metric" ||
		p0.IntervalSec != 300 || !p0.Enabled {
		t.Fatalf("plan[0] = %+v", p0)
	}
	p1 := cfg.Edge.LocalPlans[1]
	if p1.Enabled || p1.Command != "df -h" || p1.TimeoutSec != 15 {
		t.Fatalf("plan[1] = %+v", p1)
	}
	if cfg.Persistence.TelemetrySpool.ReplayRatePerSec != 5 {
		t.Fatalf("replay_rate_per_sec = %d, want 5", cfg.Persistence.TelemetrySpool.ReplayRatePerSec)
	}
}

// TestDefaultConfig_BPFStreamDisabled（#81 验收）：telemetry.bpf_stream.enabled
// 缺省必须为 false——不开启就零开销，必须显式打开才接管常驻插件 stdout。
func TestDefaultConfig_BPFStreamDisabled(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Telemetry.BPFStream.Enabled {
		t.Fatal("Telemetry.BPFStream.Enabled should default to false")
	}
}

// TestLoadConfig_BPFStream 验证 telemetry.bpf_stream.enabled 的 YAML 解析
// 与规范化往返（Materialize → Parse 版本稳定）。
func TestLoadConfig_BPFStream(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
telemetry:
  bpf_stream:
    enabled: true
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Telemetry.BPFStream.Enabled {
		t.Fatal("telemetry.bpf_stream.enabled not parsed")
	}
	// 规范化往返：序列化后再解析保持一致。
	raw, err := yamlMarshal(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	round, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse round-trip: %v", err)
	}
	if !round.Telemetry.BPFStream.Enabled {
		t.Fatal("round-trip lost telemetry.bpf_stream.enabled")
	}
}
