// Command vuln_scanner 是漏洞深扫插件（TuxBuddy#32 分期 4，manage-agent#123）：
// 对显式声明的扫描根（scan_roots）执行 trivy fs 扫描（语言依赖清单），把
// 发现按 data_type=44 经 SDK 通道推给控制面，由 vuln 域按 agent 对账入库
// （source=plugin-trivy；宿主系统包走 #112 的包清单扫描，本插件补依赖面）。
//
// 决策定案（#123 D1/D2/D3）：控制面匹配（插件只报发现不做本地评分/对账，
// 复用 findings 面与对账）；扫描器 = trivy（随包分发，fetch-trivy.sh 固定
// 版本 + 上游校验和）；扫描根 = 配置显式声明（不做自动全盘发现）。
//
// 双层开关（照 #79 PSI 门控）：清单 enable: false = agent 不拉起；
// vuln_scanner.enabled: false = 拉起后不执行扫描、不外呼漏洞库。
// trivy 二进制缺席 → 结构化 unsupported，不伪造扫描。
//
// cron 模式（清单 cron 字段调度，缺省每日一次随机错峰）；库刷新到期时
// 先 `trivy image --download-db-only`（需外网），失败且已有旧库继续。
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/sdk"
	"github.com/tuxbuddy/manage-agent/plugins/vuln-scanner/config"
)

// PluginVersion 与清单 version 保持同步。
const PluginVersion = "v1.0.0"

// setWorkingDir 将工作目录切到可执行文件所在目录（相对路径/本地回退配置
// 文件行为可预期）。
func setWorkingDir() {
	ex, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to get program path")
		os.Exit(1)
	}
	if err := os.Chdir(filepath.Dir(ex)); err != nil {
		fmt.Fprintln(os.Stderr, "Failed to change working dir:", err)
		os.Exit(1)
	}
}

// pluginCapability 与清单 capabilities 同口径（issue #6）：执行随包分发的
// trivy（只读扫描 scan_roots），漏洞库刷新需出网。
func pluginCapability() *sdk.Capabilities {
	return &sdk.Capabilities{
		Name:             "linux.vuln.scan",
		Version:          "v1",
		Provider:         "manage-agent",
		RiskLevel:        sdk.RiskLevelMedium,
		ReadOnly:         true,
		ApprovalRequired: false,
		Requirements:     sdk.Requirements{OS: "linux"},
	}
}

func main() {
	// cron 模式由 agent 调度；本进程一次运行 = 一轮扫描（手动补扫同入口）。
	setWorkingDir()

	logger := newLogger()

	cfg, err := config.Load()
	if err != nil {
		logger.Error("load config failed", "err", err.Error())
		os.Exit(1)
	}
	if !cfg.VulnScanner.Enabled {
		// 缺省关：拉起也不扫描不外呼，静默退出（不伪造 unsupported——
		// 是配置关闭而非能力缺失）。
		logger.Info("vuln_scanner disabled, exit")
		return
	}
	if err := cfg.Validate(); err != nil {
		logger.Error("config invalid", "err", err.Error())
		os.Exit(1)
	}
	if _, err := os.Stat(cfg.VulnScanner.TrivyPath); err != nil {
		logger.Error("trivy binary missing (fetch-trivy.sh 未执行或打包缺件)", "path", cfg.VulnScanner.TrivyPath)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	timeout := time.Duration(cfg.VulnScanner.TimeoutSec) * time.Second
	if dbFresh(cfg.VulnScanner.CacheDir, cfg.VulnScanner.DBRefreshHours, time.Now()) {
		logger.Info("trivy db cache fresh", "cache_dir", cfg.VulnScanner.CacheDir)
	} else if refreshDB(ctx, cfg.VulnScanner.TrivyPath, cfg.VulnScanner.CacheDir, timeout,
		func(msg string, args ...any) { logger.Warn(msg, args...) }) {
		logger.Info("trivy db refreshed", "cache_dir", cfg.VulnScanner.CacheDir)
	} else {
		logger.Error("trivy db unavailable (refresh failed and no cache), exit")
		os.Exit(1)
	}

	all := make([]trivyFinding, 0, 64)
	for _, root := range cfg.VulnScanner.ScanRoots {
		result, err := scanRoot(ctx, cfg.VulnScanner.TrivyPath, cfg.VulnScanner.CacheDir,
			root, timeout, cfg.VulnScanner.MaxFindingsPerScan)
		if err != nil {
			logger.Error("scan root failed", "root", root, "err", err.Error())
			continue
		}
		if result.Unsupported != "" {
			logger.Info("scan root unsupported", "root", root, "reason", result.Unsupported)
			continue
		}
		logger.Info("scan root done", "root", root, "findings", len(result.Findings),
			"truncated", result.Truncated)
		all = append(all, result.Findings...)
	}
	if len(all) > cfg.VulnScanner.MaxFindingsPerScan*len(cfg.VulnScanner.ScanRoots) {
		all = all[:cfg.VulnScanner.MaxFindingsPerScan*len(cfg.VulnScanner.ScanRoots)]
	}

	frames, err := pushFindings(cfg.Name, PluginVersion, all, sdk.Push)
	if err != nil {
		logger.Error("push findings failed（控制面按最新完整批次对账，本轮不入库）", "err", err.Error())
		os.Exit(1)
	}
	logger.Info("vuln scan run finished", "findings", len(all), "frames", frames)
}
