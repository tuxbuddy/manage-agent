package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	dc "github.com/tuxbuddy/manage-agent/internal/datachan/server"
	"github.com/tuxbuddy/manage-agent/internal/plugin"
	"github.com/tuxbuddy/manage-agent/internal/protect"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/action"
	"github.com/tuxbuddy/manage-agent/internal/agentlog"
	"github.com/tuxbuddy/manage-agent/internal/cgroup"
	"github.com/tuxbuddy/manage-agent/internal/command"
	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/connector"
	"github.com/tuxbuddy/manage-agent/internal/data"
	"github.com/tuxbuddy/manage-agent/internal/filepull"
	"github.com/tuxbuddy/manage-agent/internal/fingerprint"
	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
	"github.com/tuxbuddy/manage-agent/internal/httpreport"
	"github.com/tuxbuddy/manage-agent/internal/identity"
	"github.com/tuxbuddy/manage-agent/internal/metrics"
	"github.com/tuxbuddy/manage-agent/internal/policy"
	"github.com/tuxbuddy/manage-agent/internal/protocol"
	"github.com/tuxbuddy/manage-agent/internal/reconcile"
	"github.com/tuxbuddy/manage-agent/internal/register"
	"github.com/tuxbuddy/manage-agent/internal/taskrunner"
	"github.com/tuxbuddy/manage-agent/internal/upgrade"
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

	configPath := flag.String("config", "/opt/manage-agent/config.yaml", "path to config file")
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
	cfgRuntime := config.NewRuntime(cfg)
	applier := config.NewApplier(*configPath, cfg)

	// 节点本地策略引擎（manage-agent#29）：控制面下发的命令/动作先经本地
	// 裁决，不满足即拒绝并回执 DENIED_BY_LOCAL_POLICY。enable=false 时
	// 保持历史行为；配置非法时 fail closed。两个通道（HTTP 直连与 TCP 帧）
	// 共用同一个引擎，配置热下发通过 applier 热字段回调 Update。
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

	// 创建连接器。
	conn := connector.New(cfg.GatewayAddrs, cfg.DataDir, log)
	reconnector := connector.NewReconnector(conn, log)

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

	// HTTP 控制面模式：注册 / 心跳 / 仓库配置全部走 HTTP，不建立 TCP 帧连接。
	// 插件管理器在 HTTP 模式下同样运行：清单上报与控制面 plugin_action 都依赖它。
	if cfg.ControlPlane.Enabled {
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
		return httpreport.Run(quit, controlPlane, cfg, cfg.DataDir, version.Version, log, pluginCtrl, polEngine)
	}

	// 连接到网关。
	if !reconnector.ReconnectLoop(quit) {
		log.Info("shutdown during connection")
		return nil
	}

	// 注册流程（仅在尚无客户端证书时执行）。
	// 已注册分支：从 client.crt 的 Subject.CommonName 把 agent_id 还原出来 —
	// 这是 P0-A：旧实现里跳过注册时 agentID 一直是 0，下游 heartbeat / reporter /
	// command handler 全程使用 0 → 控制面与 small-data ack 全链路失效。
	var agentID uint64
	if !conn.HasClientCert() {
		uuid := getUUID()
		localIP := conn.LocalIP()
		fp, err := fingerprint.DetectByIP(localIP, fingerprint.Options{
			PreferIface: cfg.Fingerprint.PreferIface,
			Logger:      log,
		})
		if err != nil {
			log.Error("fingerprint detection failed", logx.ErrKey, err)
			return fmt.Errorf("fingerprint detection: %w", err)
		}
		// 成功探测后打出指纹日志；ipv6 空串表示未探测到合法 v6。
		// 注意：REGISTER 帧仅携 v4，fp.IPv6 在本 change 中仅用于日志观测，
		// 待后续联动修改 common.proto / asset-manager 后再上报。
		log.Info("fingerprint detected",
			"iface", fp.Iface,
			"ip", fp.IP,
			"ipv6", fp.IPv6,
			"mac", fp.MAC)
		reg := register.New(conn, cfg.DataDir, uuid, fp.IP, fp.MAC, log)
		agentID, err = reg.Execute()
		if err != nil {
			log.Error("registration failed", logx.ErrKey, err)
			return fmt.Errorf("registration: %w", err)
		}
		// 注册完成后，使用 mTLS 重新建立连接。
		conn.Close()
		if !reconnector.ReconnectLoop(quit) {
			return nil
		}
	} else {
		id, err := identity.LoadAgentID(cfg.DataDir)
		if err != nil {
			log.Error("recover agent_id from client cert failed",
				"data_dir", cfg.DataDir, logx.ErrKey, err)
			return fmt.Errorf("recover agent_id from client cert: %w", err)
		}
		agentID = id
		log.Info("agent_id recovered from client cert", "agent_id", agentID)
	}

	// 初始化 ongoing-tasks 的 SQLite 存储（跨 epoch 共享，生命周期跟随进程）。
	ongoingDB := cfg.LargeData.OngoingDBPath
	if ongoingDB == "" {
		ongoingDB = filepath.Join(cfg.DataDir, "ongoing.db")
	}
	store, err := data.NewOngoingStore(ongoingDB)
	if err != nil {
		log.Error("failed to open ongoing-tasks DB; large-data reports will be rejected",
			"path", ongoingDB, logx.ErrKey, err)
	}
	if store != nil {
		defer store.Close()
	}

	// 任务工作目录清理器：跟随进程生命周期周期性 sweep
	// <DataDir>/tasks/ 下按 task 划分的子目录，按 mtime 删除超过 TTL
	// 的，避免大量历史任务堆积占用磁盘。TTL/interval 由
	// cfg.Taskrunner 控制，缺省 24h / ttl4 兜底见 taskrunner 包。
	tasksDir := filepath.Join(cfg.DataDir, "tasks")
	cleanerCtx, cleanerCancel := context.WithCancel(context.Background())
	defer cleanerCancel()
	go func() {
		<-quit
		cleanerCancel()
	}()
	cleaner := taskrunner.NewWorkDirCleaner(
		tasksDir,
		time.Duration(cfg.Taskrunner.WorkDirTTLSec)*time.Second,
		time.Duration(cfg.Taskrunner.WorkDirCleanupIntervalSec)*time.Second,
		log,
	)
	cleaner.Start(cleanerCtx)
	log.Info("taskrunner workdir cleaner started",
		"tasks_dir", tasksDir,
		"ttl_sec", cfg.Taskrunner.WorkDirTTLSec,
		"interval_sec", cfg.Taskrunner.WorkDirCleanupIntervalSec)

	// 可热生效的配置项。未登记的字段一律归入「待重启」清单，由回执如实告知，
	// 不会假装已生效。登记必须在配置下发 handler 挂上之前完成，否则早到的
	// 下发会被误判成「待重启」。
	registerHotConfigFields(applier, log, cfgRuntime, cleaner, polEngine)

	// 声明式配置对账（manage-agent#28）：节点周期性把自身收敛到控制面期望
	// 状态 —— 磁盘漂移检测恢复（本地篡改 / 部分写入）+ 意图日志补齐（断线 /
	// 崩溃期间错过的下发）+ 被拒期望按退避自动重试。期望的来源是
	// CMD_CONFIG_PUSH 落下的意图日志（<data_dir>/reconcile/desired.json），
	// 因此对账器只在 TCP 帧模式接线（HTTP 控制面模式的 config.yaml 不走
	// CMD_CONFIG_PUSH，见 docs/config-apply.md §7）。
	rcJournal := reconcile.NewJournal(filepath.Join(cfg.DataDir, "reconcile"), log)
	reconciler := reconcile.NewReconciler(applier, *configPath, rcJournal, 0, log)
	// 收敛补偿钩子（任务补偿的接线点）：对账路径每次成功 apply 都会回调，
	// 后续任务域可在此把「被配置变更中断的任务」标记为 reconciled。
	reconciler.RegisterHook(func(res config.ApplyResult, cause string) {
		log.Info("config reconciled from desired state",
			"cause", cause, "version", res.Version, "status", string(res.Status))
	})
	rcCtx, rcCancel := context.WithCancel(context.Background())
	defer rcCancel()
	go func() {
		<-quit
		rcCancel()
	}()
	go reconciler.Run(rcCtx)

	// 启动 connection supervisor：管理连接生命周期，断连后自动重连。
	// 每个连接代际（epoch）启动一组 (ReadLoop, hbReporter, reporter, largeReporter)，
	// 通过 epoch-scoped context 控制生命周期。
	go connectionSupervisor(conn, reconnector, agentID, cfg, cfgRuntime, applier, *configPath, store, polEngine, rcJournal, reconciler, quit, log)

	// 目录保护
	installDir := BasePath
	protect.Protect(installDir, log)
	defer protect.Unprotect(installDir, log)

	log.Info("agent running", "agent_id", agentID)

	// 主循环：等待关闭信号。
	<-quit
	log.Info("agent shutting down")
	return nil
}

// connectionSupervisor 管理连接的生命周期。每个 epoch 代表一次成功连接
// 及其上的所有 goroutine（ReadLoop / heartbeat / reporter / largeReporter 等）。
// 当任何组件触发 TriggerReconnect 时，supervisor 取消当前 epoch，关闭连接，
// 通过 ReconnectLoop 重连，然后启动新 epoch。
// rcJournal / reconciler 是声明式配置对账（manage-agent#28）的进程级组件：
// 下发 handler 借 journal 记录期望意图，重连成功后 nudge 立即补齐断线期间
// 错过的变更。
func connectionSupervisor(
	conn *connector.Connector,
	reconnector *connector.Reconnector,
	agentID uint64,
	cfg *config.Config,
	cfgRuntime *config.Runtime,
	applier *config.Applier,
	configPath string,
	store *data.OngoingStore,
	polEngine *policy.Engine,
	rcJournal *reconcile.Journal,
	reconciler *reconcile.Reconciler,
	quit <-chan struct{},
	log logx.Logger,
) {
	epoch := 0
	for {
		epoch++
		log.Info("starting connection epoch", "epoch", epoch, "agent_id", agentID)

		// 创建 epoch-scoped context。
		epochCtx, epochCancel := context.WithCancel(context.Background())

		// --- 启动依赖 conn 的组件 ---

		// 心跳。间隔与生效配置版本都取自进程级状态：配置热生效后
		// 无需重连，下一次心跳就按新间隔排期并带上新版本号。
		hbReporter := heartbeat.New(conn, cfg.HeartbeatInterval, agentID, log)
		hbReporter.SetIntervalProvider(cfgRuntime.HeartbeatInterval)
		hbReporter.SetConfigVersionProvider(applier.Version)
		hbReporter.Start()

		// 小数据上报器（待发队列容量/保留期来自 persistence.pending_queue，#42）
		reporter := data.NewReporter(conn, agentID, log, data.WithPendingQueueLimits(data.PendingQueueLimits{
			MaxEntries:       cfg.Persistence.PendingQueue.MaxEntries,
			RetainSec:        cfg.Persistence.PendingQueue.RetainSec,
			WatermarkPercent: cfg.Persistence.WatermarkPercent,
		}))
		reporter.Start()
		metrics.SetSmallDataSource(reporter.SmallDataStats)

		// 帧调度器
		dispatcher := connector.NewDispatcher(log)
		dispatcher.Register(protocol.TypeDataSmallResp, reporter.HandleAck)

		// 控制面 CMD_* handler。配置下发交给 applier：它负责校验、热生效、
		// 原子落盘与版本推进，回执据此区分「已生效 / 待重启 / 被拒绝」。
		dispatcher.Register(protocol.TypeCmdRestart,
			command.NewRestartHandler(conn, log).Handle)
		dispatcher.Register(protocol.TypeCmdConfigFetch,
			command.NewConfigFetchHandler(conn, configPath, log).Handle)
		// 配置下发（声明式对账 #28 的期望入口）：apply 前先落意图日志 ——
		// 进程在「收到期望」与「apply 完成」之间任何一点崩溃，重启后的
		// 对账都能从 journal 补齐；结果推进日志状态并同步对账器退避。
		pushApply := func(raw []byte) config.ApplyResult {
			rcJournal.RecordDesired(raw)
			res := applier.Apply(raw)
			rcJournal.MarkResult(res)
			if res.Status == config.ApplyStatusRejected {
				// 退避以「期望版本」为键（REJECTED 的 res.Version 是旧生效版本）。
				if rec, err := rcJournal.Pending(); err == nil && rec != nil && rec.Version != "" {
					reconciler.NotifyConfigRejected(rec.Version)
				}
			} else {
				reconciler.ResetBackoff("")
			}
			return res
		}
		dispatcher.Register(protocol.TypeCmdConfigPush,
			command.NewConfigPushHandler(conn, pushApply, log).Handle)
		dispatcher.Register(protocol.TypeCmdUpgrade,
			command.NewUpgradeHandler(conn, log).Handle)

		// --- TASK_PUSH (0x03) action router 接线 ---
		artifactClient := upgrade.NewArtifactClient(conn, dispatcher, log)
		artifactUploader := filepull.NewArtifactUploader(conn, dispatcher, log)

		upRep := &upgradeReporter{fw: conn, log: log}
		fpRep := &filepullReporter{fw: conn, log: log}
		rnRep := &runnerReporter{fw: conn, log: log}

		upgrader := upgrade.NewUpgrader(artifactClient, upRep, upgrade.Config{
			AgentID: agentID,
		}, log)

		puller := filepull.NewFilePuller(artifactUploader, fpRep, filepull.Config{
			AgentID: agentID,
		}, log)

		runner, runnerErr := taskrunner.NewRunner(taskrunner.Config{
			AgentID:  agentID,
			TasksDir: filepath.Join(cfg.DataDir, "tasks"),
			Policy:   polEngine,
			Download: func(ctx context.Context, md5, artifactID string, w io.Writer) error {
				return artifactClient.DownloadChunks(ctx, md5, artifactID, w)
			},
			Reporter:   rnRep,
			WorkDirTTL: time.Duration(cfg.Taskrunner.WorkDirTTLSec) * time.Second,
		}, log)
		if runnerErr != nil {
			log.Error("taskrunner.NewRunner failed; run_artifact tasks will be rejected",
				logx.ErrKey, runnerErr)
		}

		actionRouter := action.NewRouter(action.Options{
			Upgrader:       upgrader,
			Puller:         puller,
			Runner:         runner,
			Exec:           action.NewExecExecutor(upRep, polEngine, log),
			Reporter:       upRep,
			FileReporter:   fpRep,
			RunnerReporter: rnRep,
			AgentID:        agentID,
			Log:            log,
			// 用 epoch 作用域 context 作为后台分派 goroutine 的生命周期：
			// agent 收到 SIGTERM/SIGINT 触发 quit 时，connectionSupervisor
			// 会调用 epochCancel()，使在途的 upgrade / file_pull /
			// run_artifact 能感知取消并退出，避免 goroutine 与资源泄漏。
			Ctx: epochCtx,
		})
		actionRouter.Register(dispatcher)

		// 大数据上报器
		lrCfg := largeReporterConfigFrom(&cfg.LargeData)
		var largeReporter *data.LargeReporter
		if store != nil {
			largeReporter = data.NewLargeReporter(conn, store, agentID, lrCfg, log)
			largeReporter.RegisterHandlers(dispatcher)
			reporter.SetLargeReporter(largeReporter)
			metrics.SetLargeDataSource(largeReporter.LargeDataStats)
		}

		// 启动 ReadLoop
		go dispatcher.ReadLoop(epochCtx, conn)

		// 恢复大数据进行中会话
		if largeReporter != nil {
			go largeReporter.Resume(quit)
		}

		// 数据通道服务器
		dataChanServer := dc.NewServer(UnixSocketPath, log, reporter)
		if err := dataChanServer.Start(); err != nil {
			log.Error("failed to start data channel server", logx.ErrKey, err)
		}

		// 插件管理器
		pluginManager, pluginErr := plugin.NewPluginManager(cfg, log)
		var bpfSink *httpreport.BPFStreamSink
		if pluginErr != nil {
			log.Error("failed to start plugin manager", logx.ErrKey, pluginErr)
		} else {
			// 常驻插件事件流（#81）：旧 TCP 帧模式同样接入遥测 sink
			// （reporter.Report 兼容）。HTTP 模式由 httpreport.Run 接线。
			if cfg.Telemetry.BPFStream.Enabled {
				bpfSink = httpreport.NewBPFStreamSink(epochCtx, reporter, log, httpreport.BPFStreamOptions{})
				pluginManager.SetBPFStreamSink(bpfSink)
				log.Info("bpf stream telemetry enabled",
					"mode", "tcp", "batch_window", 5*time.Second, "batch_max_lines", 200)
			}
			pluginManager.Start()
			metrics.SetPluginSource(func() []metrics.PluginSnapshot {
				return pluginSnapshots(pluginManager.Snapshot())
			})
		}

		// 内置数据采集器
		collector := data.NewCollector(collectorConfigFrom(&cfg.Collector), reporter, agentID, log)
		collector.RunWithContext(epochCtx)

		log.Info("epoch components started", "epoch", epoch)

		// --- 等待断连信号或关闭信号 ---
		select {
		case <-conn.Notify():
			log.Warn("connection lost, stopping epoch components", "epoch", epoch)
		case <-quit:
			log.Info("shutdown signal received, stopping epoch", "epoch", epoch)
			epochCancel()
			hbReporter.Stop()
			reporter.Stop()
			collector.Stop()
			dataChanServer.Stop()
			if pluginManager != nil {
				pluginManager.Stop()
			}
			if bpfSink != nil {
				bpfSink.Close()
			}
			return
		}

		// --- 停止当前 epoch 的所有组件 ---
		epochCancel()
		hbReporter.Stop()
		reporter.Stop()
		collector.Stop()
		dataChanServer.Stop()
		if pluginManager != nil {
			pluginManager.Stop()
		}
		if bpfSink != nil {
			bpfSink.Close()
		}
		conn.Close()

		// --- 重连 ---
		log.Info("starting reconnect loop", "epoch", epoch)
		if !reconnector.ReconnectLoop(quit) {
			log.Info("shutdown during reconnect")
			return
		}
		conn.ResetForNewEpoch()
		log.Info("reconnect succeeded, starting new epoch", "epoch", epoch+1)
		// 断线恢复强制对账一次：补齐断线期间错过的配置变更（#28）。
		reconciler.Nudge("reconnect")
	}
}

// largeReporterConfigFrom 把 YAML 中的 LargeDataConfig 转换为运行时使用的
// data.LargeReporterConfig；用户未在 YAML 中显式覆盖的字段，沿用
// DefaultLargeReporterConfig 中的默认值。
func largeReporterConfigFrom(y *config.LargeDataConfig) data.LargeReporterConfig {
	cfg := data.DefaultLargeReporterConfig()
	if y.MaxDataSizeMB > 0 {
		cfg.MaxDataSize = uint64(y.MaxDataSizeMB) * 1024 * 1024
	}
	if y.PerFragmentTimeoutMs > 0 {
		cfg.PerFragmentTimeout = time.Duration(y.PerFragmentTimeoutMs) * time.Millisecond
	}
	if y.PerFragmentRetries > 0 {
		cfg.PerFragmentRetries = y.PerFragmentRetries
	}
	if y.SessionTimeoutSec > 0 {
		cfg.SessionTimeout = time.Duration(y.SessionTimeoutSec) * time.Second
	}
	if y.ReqNewWaitTimeoutMs > 0 {
		cfg.ReqNewWaitTimeout = time.Duration(y.ReqNewWaitTimeoutMs) * time.Millisecond
	}
	if y.RestartRetries > 0 {
		cfg.RestartRetries = y.RestartRetries
	}
	if y.ResumeSkipOnMissing != nil {
		cfg.ResumeSkipOnMissing = *y.ResumeSkipOnMissing
	}
	return cfg
}

// collectorConfigFrom 把 YAML 中的 CollectorConfig 映射为 data 包内使用
// 的运行时配置；未显式填写时沿用 DefaultCollectorConfig 的关闭态。
func collectorConfigFrom(y *config.CollectorConfig) data.CollectorConfig {
	cfg := data.DefaultCollectorConfig()
	if y == nil {
		return cfg
	}
	cfg.Enabled = y.Enabled
	if y.IntervalSec > 0 {
		cfg.Interval = time.Duration(y.IntervalSec) * time.Second
	}
	if y.PayloadBytes > 0 {
		cfg.PayloadSize = y.PayloadBytes
	}
	return cfg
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

func getUUID() string {
	data, err := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if err != nil {
		data, _ = os.ReadFile("/etc/machine-id")
	}
	if len(data) > 0 {
		return strings.TrimSpace(string(data))
	}
	return "unknown"
}
