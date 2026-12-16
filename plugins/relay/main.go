// Command relay 是通用多跳中继（L4 隧道 + 层级前缀路由）的插件/独立进程入口。
//
// 两种运行形态共用同一进程：
//   - manage-agent daemon 插件：agent 以 MANAGE_PLUGIN_CONFIG 传入插件清单路径
//     （<plugins_conf_dir>/relay.yaml），节点配置位于清单顶层 relay: 段；
//   - 独立运行：relay -config /path/to/relay.conf.yml（根节点即节点配置）。
//
// 开关：relay.enabled 默认 false；关闭时不监听、不拨号，进程静默等待信号。
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
	"github.com/tuxbuddy/manage-agent/plugins/relay/relay"
)

// resolveConfigPath 解析配置文件路径：-config > RELAY_CONFIG > MANAGE_PLUGIN_CONFIG
// > 缺省 app.conf.yml。
func resolveConfigPath(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if v := os.Getenv("RELAY_CONFIG"); v != "" {
		return v
	}
	if v := os.Getenv("MANAGE_PLUGIN_CONFIG"); v != "" {
		return v
	}
	return "app.conf.yml"
}

func main() {
	var cfgPath string
	flag.StringVar(&cfgPath, "config", "", "path to relay config (default: RELAY_CONFIG / MANAGE_PLUGIN_CONFIG / app.conf.yml)")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	path := resolveConfigPath(cfgPath)
	cfg, err := config.LoadFile(path)
	if err != nil {
		logger.Error("load relay config failed", "path", path, "err", err)
		os.Exit(1)
	}
	logger = logger.With("config", path)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if !cfg.Enabled {
		// 默认关：不监听任何端口、不发起任何出站拨号，静默等待停止信号。
		logger.Info("relay is disabled (relay.enabled=false); idling")
		<-ctx.Done()
		return
	}

	// OPEN 审计默认关：关闭时不建 reporter/goroutine，节点不产生审计事件。
	var audit *auditReporter
	opts := relay.Options{}
	if cfg.Audit.Enabled {
		audit = newAuditReporter(ctx, *cfg, logger)
		opts.AuditSink = audit.Sink
	}
	node, err := relay.NewWithOptions(*cfg, logger, opts)
	if err != nil {
		if audit != nil {
			audit.Close()
		}
		logger.Error("init relay node failed", "err", err)
		os.Exit(1)
	}
	logger.Info("relay node starting", "node_id", cfg.NodeID, "listen", cfg.Listen,
		"links", len(cfg.Links), "expose", len(cfg.Expose), "ingress", len(cfg.Ingress),
		"tls", cfg.TLS.EnabledForUse(), "telemetry", cfg.Telemetry.Enabled, "audit", cfg.Audit.Enabled)
	// 运行态自观测默认关：关闭时 startTelemetry 不建 goroutine/ticker、不触发 SDK 握手。
	if err := startTelemetry(ctx, *cfg, node.Stats, logger); err != nil {
		if audit != nil {
			audit.Close()
		}
		logger.Error("init relay telemetry failed", "err", err)
		os.Exit(1)
	}
	err = node.Run(ctx)
	if audit != nil {
		audit.Close()
	}
	if err != nil {
		logger.Error("relay node stopped with error", "err", err)
		os.Exit(1)
	}
	logger.Info("relay node stopped")
}
