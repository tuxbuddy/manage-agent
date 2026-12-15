// Command kmsg_monitor 是内核日志规则监测插件（manage-agent#89）：
// 按预置/可配置规则有界扫描 /dev/kmsg，命中内核错误模式（kernel BUG/oops、
// EXT4-fs error、XFS error、Read-only file system、PCIe AER、MCE、RCU
// stall、NETDEV WATCHDOG）产出问题事件。
//
// 开关 kmsg_rules.enabled **默认 false**：未开启不打开 /dev/kmsg、不起
// 扫描循环，零开销零序列（读 /dev/kmsg 需特权且日志量不可控，按节点角色
// 显式开启）。
//
// 事件出口边界（issue D2）：事件 kind 为 kernel.log_pattern（本地定义，
// 尚未走 bpf-event/v1 共享命名表四文件同步与控制面 ingest 白名单），因此
// 事件面为**本地记录 + 结构化日志**，不伪造已接通的契约通道；命中/抑制/
// 覆盖度经 SDK 指标通道（已接通）上报，kind 契约面接线后在 README/issues
// 记录补齐路径。
//
// 与既有事件源的边界（见 rules 包注释）：块层 I/O error 归 disk-health
// #44；hung task / softlockup / OOM 归 ebpf-sensor #73 与 OOM 探针——本
// 插件明确排除这些行，不重复上报。
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/tuxbuddy/manage-agent/plugins/kmsg-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/kmsg-monitor/logger"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
)

// setWorkingDir 将当前进程工作目录切换为可执行文件所在目录，
// 这样配置文件、日志、数据等使用相对路径时行为可预期。任一步骤失败将直接退出进程。
func setWorkingDir() {
	ex, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to get program path")
		os.Exit(1)
	}
	exPath := filepath.Dir(ex)

	err = os.Chdir(exPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to change working dir")
		os.Exit(1)
	}
}

// pluginCapability 是与 manifest capabilities 同口径的能力声明（issue #6）：
// 读 /dev/kmsg 需要 CAP_SYSLOG（dmesg_restrict 环境）。
func pluginCapability() *sdk.Capabilities {
	return &sdk.Capabilities{
		Name:             "linux.kernel.log.read",
		Version:          "v1",
		Provider:         "manage-agent",
		RiskLevel:        sdk.RiskLevelLow,
		ReadOnly:         true,
		ApprovalRequired: false,
		Requirements: sdk.Requirements{
			OS:         "linux",
			Privileges: []string{"CAP_SYSLOG"},
		},
		Supports: sdk.Supports{Idempotency: true, Verification: true},
	}
}

// main 是 kmsg-monitor 插件的入口（manage-agent#89）：
// 1) 切换工作目录；2) 加载配置；3) 初始化日志；
// 4) 启动 Worker（enabled=false 时零开销静默）；5) 监听 SIGINT/SIGTERM
// 优雅停机。
func main() {
	setWorkingDir()

	var cfgPath string
	flag.StringVar(&cfgPath, "config", "app.conf.yml", "path to config file")
	flag.Parse()
	cfg, err := config.NewAppConfig(cfgPath)
	if err != nil {
		fmt.Printf("Failed to load config: %v\n", err)
		os.Exit(1)
	}

	_ = logger.InitLogger(cfg.App.LogLevel)
	logger.Info("Kmsg Monitor started")

	// 能力声明：握手帧携带（与 manifest 同口径）。
	sdk.DeclarePluginCapabilities(pluginCapability())

	worker := NewWorker(cfg)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go worker.Start()

	select {
	case <-sigCh:
		logger.Info("Received signal: %v", sigCh)
		worker.Stop()
		logger.Info("Kmsg Monitor stopped gracefully")
	}
}
