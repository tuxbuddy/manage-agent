package httpreport

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/tuxbuddy/manage-plugins/protocol/agent"

	"github.com/oekit/logx"
	"github.com/oekit/pkg/timex"

	"github.com/tuxbuddy/manage-agent/internal/config"
	dc "github.com/tuxbuddy/manage-agent/internal/datachan/server"
	"github.com/tuxbuddy/manage-agent/internal/edge"
	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
	"github.com/tuxbuddy/manage-agent/internal/metrics"
	"github.com/tuxbuddy/manage-agent/internal/outbox"
	"github.com/tuxbuddy/manage-agent/internal/plugin"
	"github.com/tuxbuddy/manage-agent/internal/taskrunner"
	"github.com/tuxbuddy/manage-plugins/policy"
)

const (
	minHeartbeatInterval = 5 * time.Second
	defaultHeartbeat     = 60 * time.Second

	registerBackoffInit    = time.Second
	registerBackoffMax     = 5 * time.Minute
	errRegisterTokenAbsent = "register_token is required"

	// 注册失败日志采样（issue #67）：前 registerBackoffLogEarly 档逐档 ERROR，
	// 之后每 registerBackoffLogEvery 档一条，避免永久失败按轮刷屏。
	registerBackoffLogEarly = 8
	registerBackoffLogEvery = 4
)

// jitterInterval 返回 ±15% 抖动后的间隔：集群批量重启后各 agent 的轮询相位
// 错开，避免对控制面形成同步请求尖峰。
func jitterInterval(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	// ±15% 抖动 = [0.85d, 1.15d)：基线 0.85d 加 [0, 0.30d) 的饱和抖动。
	return timex.AddJitter(d*85/100, int64(d*30/100))
}

// identityGuard 并发安全地暴露当前 agent id：重注册发生在心跳/仓库循环里，
// 而命令、ops、指标 goroutine 都会同时读取它。
type identityGuard struct {
	mu      sync.RWMutex
	agentID uint64
}

func (g *identityGuard) set(id uint64) {
	g.mu.Lock()
	g.agentID = id
	g.mu.Unlock()
}

func (g *identityGuard) id() uint64 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.agentID
}

// Run 运行 HTTP 上报循环，直到 quit 关闭。
// 启动时先注册（无持久状态时，失败按指数退避重试）并立即心跳/拉取一次，
// 之后按间隔重复；命令拉取与仓库应用在独立 goroutine 中执行，
// 不会阻塞心跳与退出响应。
// pol 是节点本地策略引擎（manage-agent#29），nil = 不裁决。
// appCfg 是完整配置（#42 的 persistence 容量口径、#43 的 edge 离线自治
// 从这里取）；nil 时相关节按零值/缺省处理。
func Run(quit <-chan struct{}, cfg config.ControlPlaneConfig, appCfg *config.Config, dataDir, version string, log logx.Logger,
	plugins PluginController, pol *policy.Engine,
) error {
	cfg = preparePaths(cfg, dataDir)
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}

	// 离线探测（#43）：所有控制面请求的可达性信号汇聚到 tracker。
	// 传输失败连击达到阈值即开离线窗口；收到响应（含 401/业务错误）
	// 即视为可达。纯观测，不受 edge.enabled 影响。
	var edgeCfg config.EdgeConfig
	if appCfg != nil {
		edgeCfg = appCfg.Edge
	}
	tracker := edge.NewTracker(edgeCfg.OfflineFailureThreshold)
	client.SetReachabilityHook(tracker.Record)

	identity, err := CollectIdentity(version)
	if err != nil {
		return fmt.Errorf("collect identity: %w", err)
	}
	statePath := resolveStatePath(cfg.StateFile, dataDir)
	state, err := loadState(statePath)
	if err != nil {
		return err
	}
	if state == nil {
		state = &State{}
	}
	if token := strings.TrimSpace(cfg.AgentToken); token != "" {
		state.AgentToken = token
	}

	ids := &identityGuard{}
	if state.AgentID != 0 {
		ids.set(state.AgentID)
	}

	// runCtx 尽早建立（#120）：注册、心跳与各后台环都取它的子 context，
	// quit → cancelRun 后在途的注册/心跳请求立即中止，退出不再被
	// 单个 30s 超时的同步调用拖住。
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()

	// 运行期重注册用 TryLock 去重：心跳与仓库循环同时收到 401 时只触发一次。
	var reRegMu sync.Mutex
	setRegister := func(ctx context.Context) error {
		if strings.TrimSpace(cfg.RegisterToken) == "" {
			return fmt.Errorf("control_plane.%s for first registration", errRegisterTokenAbsent)
		}
		result, err := client.Register(ctx, identity, cfg.RegisterToken)
		if err != nil {
			return err
		}
		state.AgentID = result.AgentID
		state.AgentToken = result.AgentToken
		ids.set(result.AgentID)
		if err := saveState(statePath, *state); err != nil {
			return fmt.Errorf("persist agent state: %w", err)
		}
		if err := installIssuedCertificate(client, cfg, dataDir, result); err != nil {
			return fmt.Errorf("install issued client certificate: %w", err)
		}
		log.Info("agent registered over HTTP",
			"agent_id", result.AgentID,
			"hostname", identity.Hostname)
		return nil
	}
	ensureRegistered := func(ctx context.Context, cause string) {
		if !reRegMu.TryLock() {
			return
		}
		defer reRegMu.Unlock()
		if err := setRegister(ctx); err != nil {
			log.Error("re-register after "+cause+" failed", logx.ErrKey, err)
		}
	}

	// 启动注册判定（issue #67）：
	//   - state 缺身份（新装/损坏）→ 必须注册，指数退避阻塞至成功（原语义不变）；
	//   - state 完整时，只有控制面确实做 mTLS 签发（control_plane.client_cert_issuer
	//     非空）且本地还没有客户端证书，才为换证书重注册。绝不再以
	//     register_token != "" 作为触发条件：release 控制面缺省禁用共享注册
	//     令牌，存量配置里的共享 register_token 会 403，阻塞重注册会让心跳
	//     永不启动（节点静默 offline）。补注册一律走后台，不阻塞身份恢复与
	//     心跳；服务端真要求客户端证书时首心跳 401 经 ensureRegistered 兜底。
	needRegister := state.AgentID == 0 || state.AgentToken == ""
	if !needRegister && needIssuedCertificate(cfg) {
		needRegister = true
	}
	switch {
	case !needRegister:
		client.SetAgentToken(state.AgentToken)
		log.Info("agent identity restored", "agent_id", state.AgentID)
	case state.AgentID != 0 && strings.TrimSpace(state.AgentToken) != "":
		// 已有有效身份（issue #67）：重注册只为换证书/刷新令牌，绝不能阻塞
		// 心跳——退避重试放后台（reRegMu 去重，与 401 触发的 ensureRegistered
		// 互斥）；失败（如共享令牌被服务端禁用 403）时沿用 state 里的身份
		// 继续上报，而不是无限重试卡死启动。
		client.SetAgentToken(state.AgentToken)
		log.Info("agent identity restored", "agent_id", state.AgentID)
		go func() {
			if !reRegMu.TryLock() {
				return
			}
			defer reRegMu.Unlock()
			register := func() error { return setRegister(runCtx) }
			if stopped, err := registerWithBackoff(quit, register, log); stopped {
				log.Info("background register stopped before completion")
			} else if err != nil {
				log.Error("background register gave up; continuing with existing identity",
					logx.ErrKey, err)
			}
		}()
	default:
		// 服务短暂不可用不再直接退出（此前 systemd 会立刻拉起，形成紧重启风暴），
		// 指数退避重试直至成功或收到退出信号。
		register := func() error { return setRegister(runCtx) }
		if stopped, err := registerWithBackoff(quit, register, log); stopped {
			log.Info("HTTP reporter stopped before registration finished")
			return nil
		} else if err != nil {
			return fmt.Errorf("register: %w", err)
		}
	}

	interval := time.Duration(cfg.HeartbeatIntervalSec) * time.Second
	if interval <= 0 {
		interval = defaultHeartbeat
	}
	if interval < minHeartbeatInterval {
		interval = minHeartbeatInterval
	}

	// 命令任务与心跳分离：执行长命令时不阻塞心跳；worker 数量有界。
	// 控制面签发中继证书的 CRL 定时刷新（本机未启用控制面中继证书时零请求）。
	go runRelayCRLRefreshLoop(runCtx, client, dataDir, log)
	// 任务/制品工作目录清理器（#117）：TCP 分支在 main.go 启动，HTTP 分支
	// 此前从不启动——run_artifact 的 artifacts 工作目录成为清理盲区。
	// keep_artifact_workdir=true 时目录执行后保留，正是由这里按 TTL 兜底回收。
	startHTTPWorkDirCleaners(runCtx, appCfg, cfg, dataDir, log)

	// 结果 Outbox（issue #3）：命令/运维结果先落盘再回传，回传失败不丢，
	// 重启/断线恢复后由补发循环按 (task_id, attempt, fencing) 幂等补投。
	// 打开失败只降级为旧的「尽力而为直传」并打错误日志，不影响上报主链路。
	var reportOutbox *outbox.Store
	if cfg.Outbox.Enable && (cfg.ExecuteCommands || cfg.EnableOps) {
		obPath := strings.TrimSpace(cfg.Outbox.DBPath)
		if obPath == "" {
			obPath = filepath.Join(dataDir, "report_outbox.db")
		}
		limits := outbox.Limits{
			MaxEntries:      cfg.Outbox.MaxEntries,
			PendingCap:      cfg.Outbox.PendingCap,
			RetainAckedSec:  cfg.Outbox.RetainAckedSec,
			MaxSendAttempts: cfg.Outbox.MaxSendAttempts,
		}
		store, obErr := outbox.Open(obPath, limits, log)
		if obErr != nil {
			log.Error("report outbox unavailable; results will not survive restarts",
				"path", obPath, logx.ErrKey, obErr)
		} else {
			reportOutbox = store
			defer store.Close()
			disp := outbox.NewDispatcher(store, map[string]outbox.SenderFunc{
				outbox.KindCommand: func(ctx context.Context, e outbox.Entry) error {
					var rpt CommandReport
					if err := json.Unmarshal(e.Payload, &rpt); err != nil {
						return fmt.Errorf("unmarshal outbox payload: %w", err)
					}
					rpt.Attempt = e.Attempt
					rpt.FencingToken = e.FencingToken
					sendCtx, cancel := context.WithTimeout(ctx, reportTimeout)
					defer cancel()
					return client.ReportCommandTask(sendCtx, ids.id(), e.RefID, rpt)
				},
				outbox.KindOps: func(ctx context.Context, e outbox.Entry) error {
					var rpt OpsReport
					if err := json.Unmarshal(e.Payload, &rpt); err != nil {
						return fmt.Errorf("unmarshal outbox payload: %w", err)
					}
					rpt.Attempt = e.Attempt
					rpt.FencingToken = e.FencingToken
					sendCtx, cancel := context.WithTimeout(ctx, reportTimeout)
					defer cancel()
					return client.ReportOps(sendCtx, ids.id(), e.RefID, rpt)
				},
				// 诊断结果（#66）与 command/ops 同一条持久化补发路径。
				kindDiagnosis: func(ctx context.Context, e outbox.Entry) error {
					var rpt DiagnosisReport
					if err := json.Unmarshal(e.Payload, &rpt); err != nil {
						return fmt.Errorf("unmarshal outbox payload: %w", err)
					}
					rpt.Attempt = e.Attempt
					rpt.FencingToken = e.FencingToken
					sendCtx, cancel := context.WithTimeout(ctx, reportTimeout)
					defer cancel()
					return client.ReportDiagnosis(sendCtx, ids.id(), e.RefID, rpt)
				},
			}, log)
			if cfg.Outbox.ReplayIntervalSec > 0 {
				disp.SetInterval(time.Duration(cfg.Outbox.ReplayIntervalSec) * time.Second)
			}
			go disp.Run(runCtx)
			// Outbox 自监控接入本地指标面（拉取式；store.Stats 走 SQLite 计数，
			// 仅在 scrape 时执行）。
			metrics.SetOutboxSource(func() metrics.OutboxSnapshot {
				snap := metrics.OutboxSnapshot{}
				if st, stErr := store.Stats(); stErr == nil {
					snap.Pending, snap.Acked, snap.Exhausted = int64(st.Pending), int64(st.Acked), int64(st.Exhausted)
				}
				ds := disp.Stats()
				snap.ReplaySent, snap.ReplayFailed = ds.Sent, ds.Failed
				return snap
			})
			if stats, statsErr := store.Stats(); statsErr == nil && stats.Pending > 0 {
				log.Info("report outbox has unreported results; replay started",
					"path", obPath, "pending", stats.Pending)
			} else {
				log.Info("report outbox enabled", "path", obPath)
			}
		}
	}

	commandQueue := make(chan CommandTask, 64)
	// 命令队列深度接入本地指标面（拉取式：scrape 时 len(channel)）。
	metrics.SetCommandQueueSource(func() int { return len(commandQueue) })
	var commandWorkers sync.WaitGroup
	var loops sync.WaitGroup
	commandInterval := time.Duration(cfg.CommandPollIntervalSec) * time.Second
	if commandInterval <= 0 {
		commandInterval = defaultCommandPollInterval
	}
	if commandInterval < minCommandPollInterval {
		commandInterval = minCommandPollInterval
	}
	if cfg.ExecuteCommands {
		workerCount := cfg.CommandWorkers
		if workerCount <= 0 {
			workerCount = defaultCommandWorkers
		}
		if workerCount > maxCommandWorkers {
			workerCount = maxCommandWorkers
		}
		workDir := strings.TrimSpace(cfg.CommandWorkDir)
		if workDir == "" {
			workDir = dataDir
		}
		hostRoot := strings.TrimSpace(cfg.CommandHostRoot)
		if hostRoot != "" {
			if info, err := os.Stat(hostRoot); err != nil || !info.IsDir() {
				log.Warn("command_host_root is not a directory; commands will run inside the container",
					"command_host_root", hostRoot, logx.ErrKey, err)
				hostRoot = ""
			}
		}
		worker := newCommandWorker(client, ids.id, workDir, cfg.CommandMaxOutputBytes, hostRoot,
			cfg.CommandHostAllow, cfg.CommandHostDeny, pol, reportOutbox, log)
		for i := 0; i < workerCount; i++ {
			commandWorkers.Add(1)
			go func() {
				defer commandWorkers.Done()
				worker.loop(runCtx, commandQueue)
			}()
		}
		// 命令拉取独立成环：队列满且 worker 全忙时只拖慢拾取，不影响心跳/退出。
		loops.Add(1)
		go func() {
			defer loops.Done()
			commandPollLoop(runCtx, client, ids.id, commandQueue, commandInterval, log)
		}()
		log.Info("command execution enabled",
			"workers", workerCount,
			"work_dir", workDir,
			"host_root", hostRoot,
			"poll_interval", commandInterval)
	}

	// 远程终端（会话式 shell）：独立门控（execute_commands + enable_terminal 双开），
	// 轮询 terminal-work 维持持久 shell 进程，输出/退出经 terminal-output 回传。
	if cfg.ExecuteCommands && cfg.EnableTerminal {
		termInterval := time.Duration(cfg.TerminalPollIntervalMs) * time.Millisecond
		if termInterval <= 0 {
			termInterval = defaultTerminalPollInterval
		}
		if termInterval < minTerminalPollInterval {
			termInterval = minTerminalPollInterval
		}
		termWorker := newTerminalWorker(client, ids.id, termInterval, log)
		// 自适应空闲间隔与长轮询（#115）：空闲间隔缺省 2000ms，显式 0 关闭
		// 自适应（行为与历史一致）；长轮询缺省关闭。
		termWorker.setPollOptions(time.Duration(cfg.TerminalIdlePollIntervalMs)*time.Millisecond, cfg.TerminalLongPoll)
		// enable_terminal 实际生效状态随心跳上报（terminal_enabled，#115）。
		client.SetTerminalEnabled(true)
		loops.Add(1)
		go func() {
			defer loops.Done()
			termWorker.loop(runCtx)
		}()
		log.Info("remote terminal enabled",
			"poll_interval", termInterval,
			"idle_poll_interval", time.Duration(cfg.TerminalIdlePollIntervalMs)*time.Millisecond,
			"long_poll", cfg.TerminalLongPoll)
	}

	// 主机文件管理（只读）：独立门控 enable_file_manager（默认关），
	// 轮询 file-work 执行 list / stat / read / download，所有路径限制在 file_root 内。
	if cfg.EnableFileManager {
		fileRoot := strings.TrimSpace(cfg.FileRoot)
		if fileRoot == "" {
			fileRoot = "/"
		}
		if info, err := os.Stat(fileRoot); err != nil || !info.IsDir() {
			log.Warn("file_root is not a directory; file manager disabled",
				"file_root", fileRoot, logx.ErrKey, err)
		} else {
			fileInterval := time.Duration(cfg.FilePollIntervalMs) * time.Millisecond
			if fileInterval <= 0 {
				fileInterval = defaultFilePollInterval
			}
			if fileInterval < minFilePollInterval {
				fileInterval = minFilePollInterval
			}
			fileIdle := time.Duration(cfg.FileIdlePollIntervalMs) * time.Millisecond
			maxDownload := cfg.FileDownloadMaxBytes
			if maxDownload <= 0 {
				maxDownload = fileDownloadDefaultMax
			}
			if maxDownload > fileDownloadHardMax {
				maxDownload = fileDownloadHardMax
			}
			fileWorker := newFileWorker(client, ids.id, fileRoot, cfg.FileDenyPaths, maxDownload, log)
			fileWorker.setPollOptions(fileInterval, fileIdle)
			// 实际生效状态随心跳上报（file_manager_enabled）。
			client.SetFileManagerEnabled(true)
			loops.Add(1)
			go func() {
				defer loops.Done()
				fileWorker.loop(runCtx)
			}()
			log.Info("file manager enabled",
				"file_root", fileRoot,
				"poll_interval", fileInterval,
				"idle_poll_interval", fileIdle,
				"max_download_bytes", maxDownload)
		}
	}

	// 仓库下发应用独立成环：ApplyRepository 会写文件并执行 shell 命令，
	// 放主循环会阻塞心跳与退出响应（此前单轮最长可拖住约 60s）。
	loops.Add(1)
	go func() {
		defer loops.Done()
		repositoryLoop(runCtx, client, ids.id, func() { ensureRegistered(runCtx, "auth failure") }, cfg, interval, log)
	}()

	pluginServer, pluginReporter := startPluginSocket(runCtx, cfg, appCfg, client, ids.id, dataDir, log)
	if pluginServer != nil {
		defer pluginServer.Stop()
	}
	// 插件数据 socket 就绪后再启动插件管理器（#109）：run_on_boot 插件首跑
	// 需要立即推送，socket 尚未启动时拨号失败会直接退出（要到下一个 cron
	// 周期才重跑）。
	if starter, ok := plugins.(interface{ Start() }); ok {
		starter.Start()
	}
	// 常驻插件事件流（#81）：开关开启时把遥测管道 sink 接线到插件管理器
	// （plugin.Manager 通过可选接口暴露；测试替身不实现则跳过）。关闭时
	// 不构造 sink、不启动批量化 goroutine。
	if appCfg != nil && appCfg.Telemetry.BPFStream.Enabled && pluginReporter != nil {
		if attacher, ok := plugins.(interface{ SetBPFStreamSink(plugin.BPFStreamSink) }); ok {
			sink := NewBPFStreamSink(runCtx, pluginReporter, log, BPFStreamOptions{})
			defer sink.Close()
			attacher.SetBPFStreamSink(sink)
			log.Info("bpf stream telemetry enabled",
				"batch_window", bpfStreamDefaultWindow,
				"batch_max_lines", bpfStreamDefaultMaxLines)
		}
	}

	// 本地计划调度（#43）：edge.enabled 时在离线窗口内执行只读计划，
	// 结果直落遥测 spool（SpoolLocalPlan），恢复后随限速补发链路上报。
	var edgeRunner *edge.Runner
	if edgeCfg.Enabled && pluginReporter != nil {
		sink := buildPlanSink(pluginReporter)
		var runPlug edge.PluginRunner
		if plugins != nil {
			runPlug = plugins.RunNow
		}
		edgeRunner = edge.NewRunnerFromConfig(edgeCfg, tracker, pol, sink, runPlug, log)
		if plans := edgeRunner.DeclaredPlans(); len(plans) > 0 {
			go edgeRunner.Run(runCtx)
			log.Info("edge local plans enabled",
				"plans", len(plans), "offline_threshold", edgeCfg.OfflineFailureThreshold)
		}
	}
	// 心跳 edge 块 + /metrics 快照源：离线窗口起止、本地计划执行数、
	// 补发条数——控制面与 Prometheus 同一份口径。
	heartbeat.RegisterBlock("edge", func() any {
		st := tracker.Status()
		st.LocalPlanRunsTotal = edgeRunner.RunsTotal()
		if pluginReporter != nil {
			st.ReplayedTotal = pluginReporter.Stats().Replayed[string(tierEvents)] +
				pluginReporter.Stats().Replayed[string(tierArtifacts)]
		}
		return st
	})
	edge.SetSnapshotSource(func() edge.Snapshot {
		st := tracker.Status()
		var runs []edge.PlanRunStat
		if edgeRunner != nil {
			st.LocalPlanRunsTotal = edgeRunner.RunsTotal()
			runs = edgeRunner.PlanRunStats()
		}
		if pluginReporter != nil {
			st.ReplayedTotal = pluginReporter.Stats().Replayed[string(tierEvents)] +
				pluginReporter.Stats().Replayed[string(tierArtifacts)]
		}
		return edge.Snapshot{Status: st, PlanRuns: runs}
	})
	if cfg.EnableOps {
		go runOpsLoop(runCtx, client, ids.id, cfg, dataDir, log, plugins, pol, reportOutbox)
		log.Info("ops task execution enabled", "poll_interval_sec", cfg.OpsPollIntervalSec)
		// 诊断任务执行器（#66）：与 ops 同门控（同属高危远程执行面——挂载
		// eBPF 探针不新增配置项，跟随 enable_ops 显式开启）。
		loops.Add(1)
		go func() {
			defer loops.Done()
			runDiagnosisLoop(runCtx, client, ids.id, cfg, appCfg, dataDir, log, pol, reportOutbox)
		}()
		log.Info("diagnosis task execution enabled", "poll_interval_sec", cfg.OpsPollIntervalSec)
	}
	if cfg.EnableMetrics {
		var persistence config.PersistenceConfig
		if appCfg != nil {
			persistence = appCfg.Persistence
		}
		loops.Add(1)
		go func() {
			defer loops.Done()
			runMetricsLoop(runCtx, client, ids.id, cfg, log, dataDir, identity.AgentUUID, persistence)
		}()
		log.Info("metrics collection enabled", "interval_sec", cfg.MetricsIntervalSec)
	}
	// 进程级 Top-K 快照（Epic#12 §1）：独立周期、独立开关，复用 metrics
	// 上报通道；不与主机指标面同频（容量增量口径见配置注释）。
	if cfg.EnableProcessTopK {
		go runProcessTopKLoop(runCtx, client, ids.id, cfg, log)
		log.Info("process top-k collection enabled",
			"interval_sec", cfg.ProcessTopKIntervalSec, "top_n", cfg.ProcessTopKTopN)
	}
	if cfg.EnableInventory {
		go runInventoryLoop(runCtx, client, ids.id, cfg, dataDir, log, plugins, pluginServer)
		log.Info("inventory collection enabled", "interval_sec", cfg.InventoryIntervalSec)
	}
	// K8s 元数据上报（manage-service#40）：节点侧只读采集（CRI 容器 +
	// 可选 Node API），凭据只在节点侧读取；缺省开启、逐项降级。
	if appCfg != nil && appCfg.K8s.Enabled {
		loops.Add(1)
		go func() {
			defer loops.Done()
			runK8sLoop(runCtx, client, ids.id, appCfg, log)
		}()
		log.Info("k8s metadata reporting enabled",
			"interval_sec", appCfg.K8s.ReportIntervalSec,
			"node_api_configured", appCfg.K8s.NodeAPI.Server != "")
	}

	// 心跳独立 goroutine（#120）：ctx 取自 runCtx，quit → cancelRun 立即中止
	// 在途心跳与 auth-failure 重注册，不再让 SIGTERM 排在最长 30s 的同步
	// 心跳之后。
	hbCtx, hbCancel := context.WithCancel(runCtx)
	defer hbCancel()
	heartbeat := func(next time.Time) {
		err := sendHeartbeat(hbCtx, next, ids.id, func(ctx context.Context, id uint64) error {
			return client.Heartbeat(ctx, id, version)
		})
		if err != nil {
			if hbCtx.Err() != nil {
				return // 停机中：不再刷日志、不再触发重注册
			}
			log.Warn("HTTP heartbeat failed", logx.ErrKey, err)
			if isAuthError(err) {
				ensureRegistered(hbCtx, "auth failure")
			}
		}
	}
	go func() {
		period := jitterInterval(interval)
		heartbeat(time.Now().Add(period))
		ticker := time.NewTicker(period)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case scheduled := <-ticker.C:
				heartbeat(scheduled.Add(period))
			}
		}
	}()

	<-quit
	cancelRun()
	stopped := make(chan struct{})
	go func() {
		commandWorkers.Wait()
		loops.Wait()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(reportTimeout):
		log.Warn("http reporter loops did not stop in time")
	}
	log.Info("HTTP reporter stopped")
	return nil
}

// registerLogSampled 决定第 attempt 次注册失败是否打 ERROR 日志（issue #67）：
// 前 registerBackoffLogEarly 档（≤128s，覆盖启动期可见性）逐档打，
// 之后每 registerBackoffLogEvery 档打一条——注册被永久拒绝（如共享注册令牌
// 在 release 控制面被禁用，403 一直重试）时不再按轮刷屏。
func registerLogSampled(attempt int) bool {
	return attempt <= registerBackoffLogEarly || attempt%registerBackoffLogEvery == 0
}

// needIssuedCertificate 判定是否需要「为换取服务端签发的客户端证书而重注册」。
// 只在显式声明控制面做 mTLS 签发（control_plane.client_cert_issuer 非空）且
// 本地尚无客户端证书时成立；register_token 是否配置不参与判定（issue #67）——
// 共享注册令牌在 release 控制面被禁用，拿它当触发条件会把启动卡死在 403 重试里。
func needIssuedCertificate(cfg config.ControlPlaneConfig) bool {
	return strings.TrimSpace(cfg.ClientCertIssuer) != "" &&
		strings.TrimSpace(cfg.ClientCertFile) == ""
}

// registerWithBackoff 以指数退避重试注册，直到成功或 quit 关闭。
// stopped=true 表示因退出信号中止（不算失败）。
//
// 失败日志按退避档位采样（issue #67）：前 8 档（≤128s）逐档 ERROR，
// 之后每 4 档一条——注册被服务端永久拒绝（如共享令牌已禁用 403）时，
// 不再每轮刷一条 ERROR。
func registerWithBackoff(quit <-chan struct{}, register func() error, log logx.Logger) (bool, error) {
	delay := registerBackoffInit
	attempt := 0
	for {
		err := register()
		if err == nil {
			return false, nil
		}
		// 配置缺失是永久错误，不重试。
		if strings.Contains(err.Error(), errRegisterTokenAbsent) {
			return false, err
		}
		attempt++
		if registerLogSampled(attempt) {
			log.Error("register failed; retrying with backoff",
				"delay", delay, "attempt", attempt, logx.ErrKey, err)
		}
		timer := time.NewTimer(delay)
		select {
		case <-quit:
			timer.Stop()
			return true, err
		case <-timer.C:
		}
		delay *= 2
		if delay > registerBackoffMax {
			delay = registerBackoffMax
		}
	}
}

// commandPollLoop 拉取命令任务并入队；ctx 取消时退出。
func commandPollLoop(ctx context.Context, client *Client, agentID func() uint64,
	queue chan<- CommandTask, interval time.Duration, log logx.Logger,
) {
	poll := func() {
		tasks, err := client.CommandTasks(ctx, agentID(), 5)
		if err != nil {
			if ctx.Err() == nil {
				log.Warn("pull command tasks failed", logx.ErrKey, err)
			}
			return
		}
		for _, task := range tasks {
			select {
			case queue <- task:
			case <-ctx.Done():
				return
			}
		}
	}
	poll()
	ticker := time.NewTicker(jitterInterval(interval))
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			poll()
		}
	}
}

// repositoryLoop 拉取仓库下发配置并应用/ack；ctx 取消时退出。
func repositoryLoop(ctx context.Context, client *Client, agentID func() uint64,
	reRegister func(), cfg config.ControlPlaneConfig, interval time.Duration, log logx.Logger,
) {
	apply := func() {
		items, err := client.RepositoryConfigs(ctx, agentID())
		if err != nil {
			if isAuthError(err) {
				reRegister()
				return
			}
			if ctx.Err() == nil {
				log.Warn("pull repository configs failed", logx.ErrKey, err)
			}
			return
		}
		for _, item := range items {
			if item.Config == nil || item.Error != "" || item.Status == "applied" {
				continue
			}
			if !cfg.ApplyRepositories {
				log.Info("repository config pending; apply_repositories is disabled",
					"distribution_id", item.DistributionID,
					"repository", item.RepositoryName)
				continue
			}
			applyErr := ApplyRepository(ctx, cfg.RepoApplyRoot, true, *item.Config)
			status, message := "applied", fmt.Sprintf("applied %d files", len(item.Config.Files))
			if applyErr != nil {
				status, message = "failed", applyErr.Error()
				log.Warn("apply repository config failed",
					"distribution_id", item.DistributionID, logx.ErrKey, applyErr)
			} else {
				log.Info("repository config applied",
					"distribution_id", item.DistributionID,
					"repository", item.RepositoryName,
					"revision", item.Revision)
			}
			if err := client.Ack(ctx, agentID(), item.DistributionID, status, message); err != nil {
				log.Warn("ack repository config failed",
					"distribution_id", item.DistributionID, logx.ErrKey, err)
			}
		}
	}
	apply()
	ticker := time.NewTicker(jitterInterval(interval))
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			apply()
		}
	}
}

// startHTTPWorkDirCleaners 在 HTTP 模式启动任务/制品工作目录清理器（#117）：
// 扫描根覆盖 <data_dir>/tasks 与 artifacts 目录（run_artifact 工作目录的
// 父目录），TTL/周期沿用 taskrunner 配置（缺省 24h / ttl÷4 且 ≥60s）。
func startHTTPWorkDirCleaners(ctx context.Context, appCfg *config.Config, cp config.ControlPlaneConfig,
	dataDir string, log logx.Logger,
) {
	var taskCfg config.TaskrunnerConfig
	if appCfg != nil {
		taskCfg = appCfg.Taskrunner
	}
	ttl := time.Duration(taskCfg.WorkDirTTLSec) * time.Second
	interval := time.Duration(taskCfg.WorkDirCleanupIntervalSec) * time.Second
	roots := []string{
		filepath.Join(dataDir, "tasks"),
		artifactDirectory(cp, dataDir),
	}
	for _, root := range roots {
		cleaner := taskrunner.NewWorkDirCleaner(root, ttl, interval, log)
		cleaner.Start(ctx)
		log.Info("taskrunner workdir cleaner started",
			"root", root,
			"ttl_sec", taskCfg.WorkDirTTLSec,
			"interval_sec", taskCfg.WorkDirCleanupIntervalSec)
	}
}

// startPluginSocket 在 HTTP 模式下启动本机插件数据 Unix socket。
// 旧 TCP 模式由 main.go 启动该 socket；HTTP 模式此前直接返回，导致
// sysinfo_collector / os_monitor 等插件的数据被丢弃。
// dataDir 用于插件遥测磁盘 spool（issue #8：events/artifacts 落盘补发）。
// spool 容量/保留期/水位与补发限速取 persistence 节（#42/#43）。
func startPluginSocket(ctx context.Context, cfg config.ControlPlaneConfig, appCfg *config.Config,
	client *Client, agentID func() uint64, dataDir string, log logx.Logger,
) (*dc.Server, *PluginReporter) {
	socket := strings.TrimSpace(cfg.PluginSocket)
	if socket == "" {
		socket = "/opt/manage-agent/var/chan.sock"
	}
	if err := os.MkdirAll(filepath.Dir(socket), 0o755); err != nil {
		log.Warn("plugin socket directory unavailable; plugin data will not be reported",
			"socket", socket, logx.ErrKey, err)
		return nil, nil
	}
	spoolDir := strings.TrimSpace(cfg.TelemetrySpoolDir)
	if spoolDir == "" {
		spoolDir = filepath.Join(dataDir, "telemetry", "spool")
	}
	var persist config.PersistenceConfig
	if appCfg != nil {
		persist = appCfg.Persistence
	}
	reporter := NewPluginReporter(ctx, client, agentID, log, TelemetryOptions{
		SpoolDir: spoolDir,
		SpoolLimits: TelemetrySpoolLimits{
			MaxBytes:         appCfg.TelemetrySpoolMaxBytes(),
			MaxEntries:       persist.TelemetrySpool.MaxEntries,
			RetainSec:        persist.TelemetrySpool.RetainSec,
			WatermarkPercent: persist.WatermarkPercent,
		},
	})
	// 遥测管道自监控接入本地指标面（拉取式：仅 scrape 时读快照）。
	metrics.SetTelemetrySource(func() metrics.TelemetrySnapshot {
		st := reporter.Stats()
		return metrics.TelemetrySnapshot{
			Dropped:        st.Dropped,
			Spooled:        st.Spooled,
			Replayed:       st.Replayed,
			ReplayFailed:   st.ReplayFailed,
			UploadFailures: st.UploadFailures,
			QueueDepth:     reporter.QueueDepths(),
			SpoolItems:     st.SpoolItems,
			SpoolBytes:     st.SpoolBytes,
		}
	})
	server := dc.NewServer(socket, log, reporter)
	if err := server.Start(); err != nil {
		log.Warn("plugin socket start failed; plugin data will not be reported",
			"socket", socket, logx.ErrKey, err)
		return nil, reporter
	}
	log.Info("plugin data socket started", "socket", socket, "spool_dir", spoolDir)
	return server, reporter
}

// preparePaths 为已持久化的证书/CA 补上默认路径（<data_dir>）。
func preparePaths(cfg config.ControlPlaneConfig, dataDir string) config.ControlPlaneConfig {
	if strings.TrimSpace(cfg.ClientCertFile) == "" {
		if path := filepath.Join(dataDir, "client.crt"); fileExists(path) {
			cfg.ClientCertFile = path
		}
	}
	if strings.TrimSpace(cfg.ClientKeyFile) == "" {
		if path := filepath.Join(dataDir, "client.key"); fileExists(path) {
			cfg.ClientKeyFile = path
		}
	}
	if strings.TrimSpace(cfg.CAFile) == "" {
		if path := filepath.Join(dataDir, "ca.crt"); fileExists(path) {
			cfg.CAFile = path
		}
	}
	return cfg
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// installIssuedCertificate 保存注册响应里的证书并切换到 mTLS。
func installIssuedCertificate(client *Client, cfg config.ControlPlaneConfig, dataDir string,
	result *RegisterResult,
) error {
	if len(result.ClientCertPEM) == 0 {
		return nil
	}
	certPath := strings.TrimSpace(cfg.ClientCertFile)
	if certPath == "" {
		certPath = filepath.Join(dataDir, "client.crt")
	}
	keyPath := strings.TrimSpace(cfg.ClientKeyFile)
	if keyPath == "" {
		keyPath = filepath.Join(dataDir, "client.key")
	}
	if err := writeSecret(certPath, result.ClientCertPEM); err != nil {
		return err
	}
	if err := writeSecret(keyPath, result.ClientKeyPEM); err != nil {
		return err
	}
	if len(result.CACertPEM) > 0 {
		caPath := strings.TrimSpace(cfg.CAFile)
		if caPath == "" {
			caPath = filepath.Join(dataDir, "ca.crt")
		}
		if err := writeSecret(caPath, result.CACertPEM); err != nil {
			return err
		}
		if err := client.SetRootCA(result.CACertPEM); err != nil {
			return err
		}
	}
	return client.SetClientCertificate(result.ClientCertPEM, result.ClientKeyPEM)
}

func writeSecret(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func isAuthError(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "invalid agent token") ||
		strings.Contains(message, "agent token required") ||
		strings.Contains(message, "401")
}

// buildPlanSink 把 edge 本地计划结果转成遥测载荷并直落 spool（#43）。
//
// 载荷形态与 classify/decode 口径一致：zlib(PluginData)，DataType 按
// 计划 kind 映射——collect_metric → TMMetrics（metrics 数据类型）、
// diag_snapshot → TMLogs（events 数据类型）；存储统一走 events 层
// （唯一具备磁盘 + 补发的层级，metrics 层是内存队列不落盘），恢复后
// 随限速补发链路上报，原始时间戳随载荷保留。
func buildPlanSink(reporter *PluginReporter) edge.Sink {
	return func(result edge.PlanResult) error {
		dt := agent.DataType_TMLogsType
		if result.Kind == "collect_metric" {
			dt = agent.DataType_TMMetricsType
		}
		body, err := json.Marshal(result)
		if err != nil {
			return fmt.Errorf("marshal plan result: %w", err)
		}
		pd := &agent.PluginData{
			Name:     "edge-local-plan:" + result.Plan,
			Version:  "1",
			DataType: dt,
			Data:     [][]byte{body},
		}
		raw, err := proto.Marshal(pd)
		if err != nil {
			return fmt.Errorf("marshal PluginData: %w", err)
		}
		var buf bytes.Buffer
		zw := zlib.NewWriter(&buf)
		if _, err := zw.Write(raw); err != nil {
			return fmt.Errorf("compress: %w", err)
		}
		if err := zw.Close(); err != nil {
			return fmt.Errorf("compress close: %w", err)
		}
		// taskID 仅用于 spool 文件名可读性：取计划名哈希。
		return reporter.SpoolLocalPlan(buf.Bytes(), fnv32(result.Plan))
	}
}

// fnv32 稳定哈希（文件名用，非安全用途）。
func fnv32(s string) uint64 {
	h := uint32(2166136261)
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return uint64(h)
}
