// Command baseline_scanner 是安全基线扫描插件（安全防护 epic 一期，
// TuxBuddy#35 / manage-agent#126）：按 D1 决策双引擎探测——oscap+SSG 优先
// （RHEL 系主场，OpenCloudOS 9 官方仓提供 openscap+SSG），Lynis 兜底
// （scripts/fetch-lynis.sh 锁版本捆绑，纯 shell 零依赖）。只报不合规项
// （fail/warning/suggestion），按 data_type=45 经 SDK 通道推控制面，由
// baseline 域按 agent 对账入库（source=plugin-baseline）。
//
// 决策定案（#126 / epic D1）：控制面对账（插件只报发现不做本地基线库，
// 复用 findings 面与对账语义）；引擎实测探测（照 ebpf-sensor 原则：
// 二进制存在 + datastream 可读才算可用，绝不 uname 猜测）。
//
// 双层开关（照 #79 PSI 门控）：清单 enable: false = agent 不拉起；
// baseline_scanner.enabled: false = 拉起后不执行扫描、不外呼。
// 双引擎都缺席 → 结构化 unsupported exit 1，不伪造扫描。
//
// 「立即扫描」通路：控制面下发现成的 ops plugin_action
// {plugin: baseline-scanner, action: run}，本进程一次运行 = 一轮扫描。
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
	"github.com/tuxbuddy/manage-agent/plugins/baseline-scanner/config"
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

// pluginCapability 与清单 capabilities 同口径：只读执行系统基线扫描
// （oscap/Lynis 均为只读审计，不改动系统配置）。
func pluginCapability() *sdk.Capabilities {
	return &sdk.Capabilities{
		Name:             "linux.baseline.scan",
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
	if !cfg.BaselineScanner.Enabled {
		// 缺省关：拉起也不扫描不外呼，静默退出（不伪造 unsupported——
		// 是配置关闭而非能力缺失）。
		logger.Info("baseline_scanner disabled, exit")
		return
	}
	if err := cfg.Validate(); err != nil {
		logger.Error("config invalid", "err", err.Error())
		os.Exit(1)
	}

	// 引擎选定（D1：auto = oscap+SSG 优先、Lynis 兜底）。datastream 仅
	// oscap 引擎使用；双引擎都不可用 = 结构化 unsupported。
	engine, datastream := selectEngine(cfg)
	if engine == "" {
		logger.Error("no baseline engine available（oscap/ssg 与 lynis 均缺席；"+
			"RHEL 系安装 openscap-scanner scap-security-guide，或执行 scripts/fetch-lynis.sh）",
			"engine_cfg", cfg.BaselineScanner.Engine)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	timeout := time.Duration(cfg.BaselineScanner.TimeoutSec) * time.Second
	logger.Info("baseline scan start", "engine", engine)

	var findings []BaselineFinding
	switch engine {
	case oscapEngine:
		findings, err = scanOscap(ctx, cfg.BaselineScanner.OscapPath, datastream,
			cfg.BaselineScanner.CacheDir, cfg.BaselineScanner.ScanProfiles, timeout)
		if err == nil {
			logger.Info("oscap eval done", "datastream", datastream, "findings", len(findings))
		}
	case lynisEngine:
		findings, err = runLynis(ctx, cfg.BaselineScanner.LynisPath,
			cfg.BaselineScanner.CacheDir, timeout)
		if err == nil {
			logger.Info("lynis audit done", "findings", len(findings))
		}
	}
	if err != nil {
		logger.Error("baseline scan failed（本轮不推送，控制面保留上一完整批次）", "engine", engine, "err", err.Error())
		os.Exit(1)
	}
	if len(findings) > cfg.BaselineScanner.MaxFindingsPerScan {
		findings = findings[:cfg.BaselineScanner.MaxFindingsPerScan]
		logger.Warn("findings truncated", "max", cfg.BaselineScanner.MaxFindingsPerScan)
	}

	frames, err := pushBaselineFindings(cfg.Name, PluginVersion, engine, findings, sdk.Push)
	if err != nil {
		logger.Error("push findings failed（控制面按最新完整批次对账，本轮不入库）", "err", err.Error())
		os.Exit(1)
	}
	logger.Info("baseline scan run finished", "engine", engine, "findings", len(findings), "frames", frames)
}

// selectEngine 按 engine 配置选定本轮引擎。返回引擎名与 oscap datastream
// 路径（仅 oscap）；空串 = 双引擎不可用（结构化 unsupported）。
func selectEngine(cfg *config.Config) (engine, datastream string) {
	switch cfg.BaselineScanner.Engine {
	case "oscap":
		ds, ok := probeOscap(cfg.BaselineScanner.OscapPath, cfg.BaselineScanner.SSGDatastream)
		if ok {
			return oscapEngine, ds
		}
		return "", ""
	case "lynis":
		if probeLynis(cfg.BaselineScanner.LynisPath) {
			return lynisEngine, ""
		}
		return "", ""
	default: // auto（含空值）
		if ds, ok := probeOscap(cfg.BaselineScanner.OscapPath, cfg.BaselineScanner.SSGDatastream); ok {
			return oscapEngine, ds
		}
		if probeLynis(cfg.BaselineScanner.LynisPath) {
			return lynisEngine, ""
		}
		return "", ""
	}
}
