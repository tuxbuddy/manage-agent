package httpreport

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/tuxbuddy/manage-agent/internal/config"
	dc "github.com/tuxbuddy/manage-agent/internal/datachan/server"
)

const (
	minHeartbeatInterval = 5 * time.Second
	defaultHeartbeat     = 60 * time.Second
)

// Run 运行 HTTP 上报循环，直到 quit 关闭。
// 启动时先注册（无持久状态时）并立即心跳/拉取一次，之后按间隔重复。
func Run(quit <-chan struct{}, cfg config.ControlPlaneConfig, dataDir, version string, log *zap.Logger,
	plugins PluginController,
) error {
	cfg = preparePaths(cfg, dataDir)
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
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

	setRegister := func() error {
		if strings.TrimSpace(cfg.RegisterToken) == "" {
			return fmt.Errorf("control_plane.register_token is required for first registration")
		}
		result, err := client.Register(context.Background(), identity, cfg.RegisterToken)
		if err != nil {
			return err
		}
		state.AgentID = result.AgentID
		state.AgentToken = result.AgentToken
		if err := saveState(statePath, *state); err != nil {
			return fmt.Errorf("persist agent state: %w", err)
		}
		if err := installIssuedCertificate(client, cfg, dataDir, result); err != nil {
			return fmt.Errorf("install issued client certificate: %w", err)
		}
		log.Info("agent registered over HTTP",
			zap.Uint64("agent_id", result.AgentID),
			zap.String("hostname", identity.Hostname))
		return nil
	}
	needRegister := state.AgentID == 0 || state.AgentToken == ""
	if !needRegister && strings.TrimSpace(cfg.ClientCertFile) == "" && strings.TrimSpace(cfg.RegisterToken) != "" {
		// 已有令牌但没有客户端证书（例如服务端启用了 mTLS 签发）：重新注册换取证书。
		needRegister = true
	}
	if needRegister {
		if err := setRegister(); err != nil {
			return fmt.Errorf("register: %w", err)
		}
	} else {
		client.SetAgentToken(state.AgentToken)
		log.Info("agent identity restored", zap.Uint64("agent_id", state.AgentID))
	}

	interval := time.Duration(cfg.HeartbeatIntervalSec) * time.Second
	if interval <= 0 {
		interval = defaultHeartbeat
	}
	if interval < minHeartbeatInterval {
		interval = minHeartbeatInterval
	}

	// 命令任务与心跳分离：执行长命令时不阻塞心跳；worker 数量有界。
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()
	commandQueue := make(chan CommandTask, 64)
	var commandWorkers sync.WaitGroup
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
		worker := newCommandWorker(client, state.AgentID, workDir, cfg.CommandMaxOutputBytes, log)
		for i := 0; i < workerCount; i++ {
			commandWorkers.Add(1)
			go func() {
				defer commandWorkers.Done()
				worker.loop(runCtx, commandQueue)
			}()
		}
		log.Info("command execution enabled",
			zap.Int("workers", workerCount),
			zap.String("work_dir", workDir),
			zap.Duration("poll_interval", commandInterval))
	}

	currentAgentID := func() uint64 { return state.AgentID }
	pluginServer := startPluginSocket(cfg, client, currentAgentID, log)
	if pluginServer != nil {
		defer pluginServer.Stop()
	}
	if cfg.EnableOps {
		go runOpsLoop(runCtx, client, currentAgentID, cfg, dataDir, log, plugins)
		log.Info("ops task execution enabled", zap.Int("poll_interval_sec", cfg.OpsPollIntervalSec))
	}
	if cfg.EnableMetrics {
		go runMetricsLoop(runCtx, client, currentAgentID, cfg, log)
		log.Info("metrics collection enabled", zap.Int("interval_sec", cfg.MetricsIntervalSec))
	}
	if cfg.EnableInventory {
		go runInventoryLoop(runCtx, client, currentAgentID, cfg, dataDir, log, plugins)
		log.Info("inventory collection enabled", zap.Int("interval_sec", cfg.InventoryIntervalSec))
	}

	pollCommands := func() {
		if !cfg.ExecuteCommands {
			return
		}
		tasks, err := client.CommandTasks(runCtx, state.AgentID, 5)
		if err != nil {
			if runCtx.Err() == nil {
				log.Warn("pull command tasks failed", zap.Error(err))
			}
			return
		}
		for _, task := range tasks {
			select {
			case commandQueue <- task:
			case <-runCtx.Done():
				return
			}
		}
	}

	tick := func() {
		if err := client.Heartbeat(context.Background(), state.AgentID, version); err != nil {
			log.Warn("HTTP heartbeat failed", zap.Error(err))
			if isAuthError(err) {
				if registerErr := setRegister(); registerErr != nil {
					log.Error("re-register after auth failure failed", zap.Error(registerErr))
					return
				}
			} else {
				return
			}
		}
		items, err := client.RepositoryConfigs(context.Background(), state.AgentID)
		if err != nil {
			log.Warn("pull repository configs failed", zap.Error(err))
			return
		}
		for _, item := range items {
			if item.Config == nil || item.Error != "" || item.Status == "applied" {
				continue
			}
			if !cfg.ApplyRepositories {
				log.Info("repository config pending; apply_repositories is disabled",
					zap.Uint64("distribution_id", item.DistributionID),
					zap.String("repository", item.RepositoryName))
				continue
			}
			applyErr := ApplyRepository(context.Background(), cfg.RepoApplyRoot, true, *item.Config)
			status, message := "applied", fmt.Sprintf("applied %d files", len(item.Config.Files))
			if applyErr != nil {
				status, message = "failed", applyErr.Error()
				log.Warn("apply repository config failed",
					zap.Uint64("distribution_id", item.DistributionID), zap.Error(applyErr))
			} else {
				log.Info("repository config applied",
					zap.Uint64("distribution_id", item.DistributionID),
					zap.String("repository", item.RepositoryName),
					zap.String("revision", item.Revision))
			}
			if err := client.Ack(context.Background(), state.AgentID, item.DistributionID, status, message); err != nil {
				log.Warn("ack repository config failed",
					zap.Uint64("distribution_id", item.DistributionID), zap.Error(err))
			}
		}
	}

	tick()
	pollCommands()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var commandTicker *time.Ticker
	if cfg.ExecuteCommands {
		commandTicker = time.NewTicker(commandInterval)
		defer commandTicker.Stop()
	}
	for {
		select {
		case <-quit:
			cancelRun()
			stopped := make(chan struct{})
			go func() {
				commandWorkers.Wait()
				close(stopped)
			}()
			select {
			case <-stopped:
			case <-time.After(reportTimeout):
				log.Warn("command workers did not stop in time")
			}
			log.Info("HTTP reporter stopped")
			return nil
		case <-ticker.C:
			tick()
		case <-commandTicker.C:
			pollCommands()
		}
	}
}

// startPluginSocket 在 HTTP 模式下启动本机插件数据 Unix socket。
// 旧 TCP 模式由 main.go 启动该 socket；HTTP 模式此前直接返回，导致
// sysinfo_collector / os_monitor 等插件的数据被丢弃。
func startPluginSocket(cfg config.ControlPlaneConfig, client *Client,
	agentID func() uint64, log *zap.Logger,
) *dc.Server {
	socket := strings.TrimSpace(cfg.PluginSocket)
	if socket == "" {
		socket = "/opt/ocm-agent/var/chan.sock"
	}
	if err := os.MkdirAll(filepath.Dir(socket), 0o755); err != nil {
		log.Warn("plugin socket directory unavailable; plugin data will not be reported",
			zap.String("socket", socket), zap.Error(err))
		return nil
	}
	reporter := NewPluginReporter(client, agentID, log)
	server := dc.NewServer(socket, log, reporter)
	if err := server.Start(); err != nil {
		log.Warn("plugin socket start failed; plugin data will not be reported",
			zap.String("socket", socket), zap.Error(err))
		return nil
	}
	log.Info("plugin data socket started", zap.String("socket", socket))
	return server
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
