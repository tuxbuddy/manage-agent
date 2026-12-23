package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/agentlog"
	"github.com/tuxbuddy/manage-agent/internal/cgroup"
	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/httpreport"
	"github.com/tuxbuddy/manage-agent/internal/metrics"
	"github.com/tuxbuddy/manage-agent/internal/plugin"
	"github.com/tuxbuddy/manage-agent/internal/policy"
	"github.com/tuxbuddy/manage-agent/internal/version"
)

const (
	BasePath       = "/opt/manage-agent"
	VarPath        = BasePath + "/var"
	UnixSocketPath = VarPath + "/chan.sock"
)

func initFolder() error {
	return initFolders(BasePath, VarPath)
}

func initFolders(paths ...string) error {
	var errs []error
	for _, path := range paths {
		if _, statErr := os.Stat(path); statErr == nil {
			continue
		} else if !errors.Is(statErr, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("stat %s: %w", path, statErr))
			continue
		}
		if err := os.MkdirAll(path, 0755); err != nil {
			errs = append(errs, fmt.Errorf("create %s: %w", path, err))
		}
	}
	return errors.Join(errs...)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "manage-agent: %v\n", err)
		os.Exit(1)
	}
}

// run 执行 agent 的完整启动与运行流程。所有可能因致命错误终止的路径
// 都通过返回 error 退出，使 main 在 os.Exit 之前能执行 run 中已注册的
// defer（如 agentlog.Sync、store.Close、protect.Unprotect 等），从而
// 保证日志刷新、mTLS 资源释放等清理流程不被跳过。
func run() error {
	if err := initFolder(); err != nil {
		fmt.Printf("init folder failed, error: %v\n", err)
	}

	configPath := flag.String("config", "etc/config.yaml", "path to config file (YAML, ${VAR} placeholders expanded; default etc/config.yaml)")
	showVersion := flag.Bool("version", false, "show version and exit")
	showShortVersion := flag.Bool("v", false, "show short version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("manage-agent", version.String())
		os.Exit(0)
	}

	if *showShortVersion {
		fmt.Println(version.Version)
		os.Exit(0)
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	log := agentlog.Init(agentlog.Config{
		Level:  cfg.Log.Level,
		Module: "agent",
		Output: cfg.Log.Output,
	})
	defer agentlog.Sync()

	log.Info("starting manage-agent", "version", version.String())

	// 本地指标面：Prometheus 拉取式 /metrics（对齐华佗的抓取形态）。
	// 缺省仅监听回环、bind 失败降级为日志——指标面不可用不影响主职责；
	// 主机采样（host_*）scrape 时现场读 /proc，与控制面上报互不干扰。
	if cfg.Metrics.Enabled {
		metrics.Init("manage-agent", version.Version)
		metricsSrv, msErr := metrics.StartServer(cfg.Metrics.Listen, cfg.Metrics.Path, log)
		if msErr != nil {
			log.Warn("metrics endpoint disabled; bind failed",
				"listen", cfg.Metrics.Listen, logx.ErrKey, msErr)
		} else {
			log.Info("metrics endpoint started",
				"listen", metricsSrv.Addr(), "path", cfg.Metrics.Path)
			defer func() {
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = metricsSrv.Shutdown(shutdownCtx)
			}()
		}
		if cfg.Metrics.Host {
			metrics.SetHostSource(httpreport.NewHostSourceWithRoot(
				httpreport.ValidMetricsHostRoot(cfg.ControlPlane.MetricsHostRoot, log)))
		}
	}

	// 配置应用器与运行时热值（manage-agent#27）。
	//
	// applier 是进程级的：控制面下发配置后由它校验、热生效、原子落盘并推进版本号；
	// cfgRuntime 承载跨连接代际存活的热值——心跳上报器每个连接代际都会重建，
	// 而配置是进程级的，热生效的值必须放在进程级状态里才不会在重连后丢失。
	applier := config.NewApplier(*configPath, cfg)

	// 节点本地策略引擎（manage-agent#29）：控制面下发的命令/动作先经本地
	// 裁决，不满足即拒绝并回执 DENIED_BY_LOCAL_POLICY。enable=false 时
	// 保持历史行为；配置非法时 fail closed。引擎进程级共用，配置热下发
	// 通过 applier 热字段回调 Update。
	polEngine := policy.New(cfg.Policy, log)

	// cgroup 资源限制
	if cfg.CGroup.Enabled {
		if err := cgroup.Apply(cfg.CGroup.CGroupPath, cfg.CGroup.CPUPercent, cfg.CGroup.MemoryMB); err != nil {
			log.Warn("cgroup apply failed", logx.ErrKey, err)
		} else {
			log.Info("cgroup limits applied",
				"cpu_percent", cfg.CGroup.CPUPercent,
				"memory_mb", cfg.CGroup.MemoryMB)
		}
	}

	// 信号处理。
	quit := make(chan struct{})
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigCh
		log.Info("received shutdown signal")
		close(quit)
	}()

	// 独立自助升级通道（self-update）：不依赖控制面任务，也不依赖 SSH。
	// 启动期自愈必须发生在任何对外服务之前 —— 上次升级没能确认成功时，
	// 这里会自动回滚并退出，让 supervisor 用旧二进制重新拉起。
	selfUpdateCtx, selfUpdateCancel := context.WithCancel(context.Background())
	defer selfUpdateCancel()
	go func() {
		<-quit
		selfUpdateCancel()
	}()
	// 启动期对账（issue #4 §7 的已知差距）：先结清旧两条升级通道（任务通道 /
	// HTTP 运维通道）留下的 pending —— 任务通道的对账原本只挂在收到第一个
	// 升级任务时，新版本启动即崩溃且此后收不到任务就没人来救。回滚发生时
	// 磁盘已是旧版本，立即退出让 supervisor 用旧二进制重新拉起。
	if execPath, rerr := resolveExecPath(); rerr != nil {
		log.Warn("cannot locate executable for upgrade reconcile", logx.ErrKey, rerr)
	} else if reconcileLegacyUpgrades(cfg, execPath, log) {
		log.Error("legacy upgrade rolled back; exiting for supervisor restart")
		agentlog.Sync()
		os.Exit(0)
	}

	startSelfUpdate(selfUpdateCtx, cfg, *configPath, applier, log)

	// 控制面任务升级通道的启动对账（manage-agent#4 收尾）：二进制被替换但
	// 升级未被确认时（升级后的首次启动不跑升级任务就到不了 upgrader 的
	// recoverOnce），启动期先结清 pending：确认新版本 / 恢复回滚点 / 留审计。
	// HTTP 运维通道的对账见 internal/httpreport（runOpsLoop），两者幂等。
	reconcileTaskUpgradePending(cfg, log)

	// 自升级事件补报（M4）：journal 落本地是硬要求，补报只是把它送到控制面，
	// 断网期间由 journal + 偏移重放兜底，服务端按事件 id 去重。排在对账之后
	// 起，使对账新写出的事件也进入补报窗口。
	startSelfUpdateReporter(selfUpdateCtx, cfg, log)

	// HTTP 控制面模式（唯一模式，2026-12-20 旧 TCP 直连模式已随服务端兼容面
	// 下线移除，见 manage-agent#124）：注册 / 心跳 / 仓库配置全部走 HTTP。
	// 插件管理器在 HTTP 模式下同样运行：清单上报与控制面 plugin_action 都依赖它。
	if !cfg.ControlPlane.Enabled {
		log.Error("control_plane.enabled must be true: legacy TCP gateway mode has been removed")
		return fmt.Errorf("control_plane.enabled=false is no longer supported")
	}
	log.Info("HTTP control-plane reporter enabled",
		"base_url", cfg.ControlPlane.BaseURL,
		"apply_repositories", cfg.ControlPlane.ApplyRepositories)
	var pluginManager *plugin.Manager
	if pm, pmErr := plugin.NewPluginManager(cfg, log); pmErr != nil {
		log.Info("plugin manager not started", logx.ErrKey, pmErr)
	} else {
		pluginManager = pm
		// Start 由 httpreport.Run 在插件数据 socket 就绪后调用（#109），
		// 避免 run_on_boot 插件首跑早于 socket 启动而失败退出。
		defer pluginManager.Stop()
		metrics.SetPluginSource(func() []metrics.PluginSnapshot {
			return pluginSnapshots(pluginManager.Snapshot())
		})
	}
	controlPlane := cfg.ControlPlane
	controlPlane.PluginsConfDir = cfg.PluginsConfDir
	// 以真正的 nil 接口传递（而非 typed-nil *Manager）：消费方的
	// `plugins == nil` 守卫才能生效，避免对 nil 调用 RunNow/Snapshot panic。
	var pluginCtrl httpreport.PluginController
	if pluginManager != nil {
		pluginCtrl = pluginManager
	}
	// HTTP 模式全量运行（注册 / 心跳 / 仓库配置 / 运维任务 / 插件管理 /
	// 插件数据 socket），返回即进程退出。
	return httpreport.Run(quit, controlPlane, cfg, cfg.DataDir, version.Version, log, pluginCtrl, polEngine)
}

// pluginSnapshots 把插件管理器的只读快照转成指标面载荷（有界：条目数
// 等于已配置插件数，状态值收敛到有界枚举）。
func pluginSnapshots(list []plugin.Status) []metrics.PluginSnapshot {
	out := make([]metrics.PluginSnapshot, 0, len(list))
	for _, st := range list {
		var lastRun int64
		if st.LastRunAt != nil {
			lastRun = st.LastRunAt.Unix()
		}
		out = append(out, metrics.PluginSnapshot{
			Name:         st.Name,
			Enabled:      st.Enabled,
			State:        st.Status,
			RestartCount: st.RestartCount,
			LastRunUnix:  lastRun,
		})
	}
	return out
}
