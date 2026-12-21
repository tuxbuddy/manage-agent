package selfupdate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/oekit/pkg/httpjson"

	"github.com/oekit/logx"
	"github.com/oekit/pkg/timex"
	"github.com/tuxbuddy/manage-agent/internal/metrics"
)

// 补充事件名（相对规格 §9.2 的扩展：清单与下载失败需要可区分的终态）。
const (
	EventManifestFailed = "manifest_failed"
	EventDownloadFailed = "download_failed"
)

// LoopConfig 是自更新轮询的配置。
type LoopConfig struct {
	// Enabled 总开关；缺省 false（高危能力默认关闭）。
	Enabled bool
	// ManifestURL 是版本清单地址。
	ManifestURL string
	// Channel 是通道（stable / beta）。
	Channel string
	// KeysFile 是受信任公钥文件；RevokedKeysFile 是吊销列表。
	KeysFile        string
	RevokedKeysFile string
	// CAFile 是校验清单/制品 HTTPS 时使用的 CA；为空则用系统根证书。
	CAFile string
	// InsecureSkipVerify 跳过 TLS 校验；默认 false。
	InsecureSkipVerify bool
	// AuthToken 是拉清单时附带的令牌（可选）。
	AuthToken string
	// PollInterval 是轮询周期；Jitter 是抖动上限。
	PollInterval time.Duration
	Jitter       time.Duration
	// DownloadTimeout 是单次下载超时。
	DownloadTimeout time.Duration
	// MinFreeMB 是下载前的可用空间下限。
	MinFreeMB int64
	// MaxVersion 是版本上限（人工灰度闸门）；AllowDowngrade 允许降级。
	MaxVersion     string
	AllowDowngrade bool
	// AllowInContainer 保留给将来支持容器内自更新；当前实现恒拒绝容器形态。
	AllowInContainer bool
	// Dir 是自更新状态目录；ExecPath / PrevPath 是二进制与回滚点路径。
	Dir      string
	ExecPath string
	PrevPath string
	// CurrentVersion 是当前运行版本。
	CurrentVersion string
	// ExitFunc 在替换完成后被调用（默认 os.Exit）。
	ExitFunc func(int)
	// OS / Arch 缺省取运行平台。
	OS   string
	Arch string
	// FS 是文件系统能力（测试可注入）；缺省用真实文件系统。
	FS FileSystem
	// Settings 承载可热生效的参数；为 nil 时用 cfg 里的静态值。
	Settings *Settings
}

// Loop 是自更新轮询器。
type Loop struct {
	cfg      LoopConfig
	log      logx.Logger
	journal  *Journal
	keys     *KeyringStore
	store    *Store
	client   *http.Client
	dl       *Downloader
	swapper  *Swapper
	fs       FileSystem
	settings *Settings
	// idleCheckInterval 是 disabled 空转检查周期；0 = 缺省 5 分钟（测试注入用）。
	idleCheckInterval time.Duration
}

// NewLoop 构造自更新轮询器。
func NewLoop(cfg LoopConfig, log logx.Logger) *Loop {
	if log == nil {
		log = logx.Nop()
	}
	if cfg.ExitFunc == nil {
		cfg.ExitFunc = os.Exit
	}
	if cfg.OS == "" {
		cfg.OS = runtime.GOOS
	}
	if cfg.Arch == "" {
		cfg.Arch = runtime.GOARCH
	}
	if cfg.Channel == "" {
		cfg.Channel = "stable"
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = time.Hour
	}
	if cfg.FS == nil {
		cfg.FS = OSFileSystem{}
	}
	store := &Store{Dir: cfg.Dir}
	client := newHTTPClient(cfg, log)
	settings := cfg.Settings
	if settings == nil {
		settings = NewSettings(cfg.Enabled, cfg.Channel, cfg.PollInterval, cfg.MaxVersion)
	}
	return &Loop{
		cfg:     cfg,
		log:     log,
		journal: &Journal{Path: filepath.Join(cfg.Dir, "journal.jsonl")},
		keys:    &KeyringStore{Path: cfg.KeysFile, RevokedPath: cfg.RevokedKeysFile},
		store:   store,
		client:  client,
		// 下载与拉清单共用同一个 HTTP 客户端：CA 与 TLS 策略必须一致，
		// 否则会出现"清单能拉、制品拉不到"的分裂行为。
		dl: &Downloader{Client: client, Timeout: cfg.DownloadTimeout, MinFreeMB: cfg.MinFreeMB},
		// 窗口用 Swapper 的默认条件式实现（门锁着才开）。
		swapper:  &Swapper{ExecPath: cfg.ExecPath, PrevPath: cfg.PrevPath, Log: log},
		fs:       cfg.FS,
		settings: settings,
	}
}

// loadCAPool 读取自定义 CA 文件并解析为证书池；读不到/无有效证书返回错误，
// 由调用方记录告警（不再静默回退系统根证书，配置错误可见）。
func loadCAPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("ca_file contains no valid certificate")
	}
	return pool, nil
}

// newHTTPClient 构造清单与制品下载用的 HTTP 客户端。
func newHTTPClient(cfg LoopConfig, log logx.Logger) *http.Client {
	if log == nil {
		log = logx.Nop()
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.InsecureSkipVerify} //nolint:gosec // 显式配置项，默认关闭
	if cfg.CAFile != "" {
		pool, err := loadCAPool(cfg.CAFile)
		if err != nil {
			log.Warn("self-update: load ca_file failed; falling back to system roots",
				"ca_file", cfg.CAFile, logx.ErrKey, err)
		} else {
			tlsCfg.RootCAs = pool
		}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
}

// disabledIdleCheckInterval 是 disabled 状态下的空转检查周期（#121）：配置
// 热推送把 self_update.enabled 从 false 翻成 true 后，轮询循环必须能自行
// 进入正常节奏——旧实现在启动时 disabled 直接 return，热启用永远不生效。
// Loop.idleCheckInterval 字段可注入，测试里压短。
const disabledIdleCheckInterval = 5 * time.Minute

// Run 周期执行自更新轮询；失败时指数退避（1m → 30m 封顶）。
// 启动时 disabled 不再直接退出（#121）：转入低频空转检查，热启用后进入
// 正常轮询。整个状态机跑在单个 goroutine 里，enabled 任意次翻转
// （false→true→false→true）都不会产生重复循环。
func (l *Loop) Run(ctx context.Context) {
	if l.effective().Enabled {
		l.pollLoop(ctx)
		return
	}
	l.idleLoop(ctx)
}

// idleLoop disabled 状态的空转检查：每 idleCheckInterval 看一次总开关，
// 打开即转入正常轮询；ctx 取消退出。
func (l *Loop) idleLoop(ctx context.Context) {
	interval := l.idleCheckInterval
	if interval <= 0 {
		interval = disabledIdleCheckInterval
	}
	l.log.Info("self-update disabled; waiting for hot enable", "check_interval", interval)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if l.effective().Enabled {
				l.pollLoop(ctx)
				return
			}
		}
	}
}

// pollLoop 正常轮询循环。热关闭（enabled 翻回 false）时不再按轮询周期空转，
// 转回 idleLoop 低频检查。
func (l *Loop) pollLoop(ctx context.Context) {
	backoff := time.Minute
	for {
		if ctx.Err() != nil {
			return
		}
		if !l.effective().Enabled {
			l.idleLoop(ctx)
			return
		}
		err := l.RunOnce(ctx)
		wait := l.effective().PollInterval
		if err != nil {
			metrics.SelfupdateRoundsTotal.WithLabelValues("error").Inc()
			l.log.Warn("self-update round failed", logx.ErrKey, err)
			wait = backoff
			backoff *= 2
			if backoff > 30*time.Minute {
				backoff = 30 * time.Minute
			}
		} else {
			metrics.SelfupdateRoundsTotal.WithLabelValues("ok").Inc()
			backoff = time.Minute
		}
		wait += l.jitter()
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// effective 返回当前生效的参数（配置热生效后立即变化）。
func (l *Loop) effective() SettingsView {
	if l.settings == nil {
		return SettingsView{Enabled: l.cfg.Enabled, Channel: l.cfg.Channel,
			PollInterval: l.cfg.PollInterval, MaxVersion: l.cfg.MaxVersion}
	}
	return l.settings.Snapshot()
}

// jitter 返回一个 [0, Jitter) 的随机偏移，避免全量节点同时拉清单。
func (l *Loop) jitter() time.Duration {
	if l.cfg.Jitter <= 0 {
		return 0
	}
	return timex.AddJitter(0, int64(l.cfg.Jitter))
}

// RunOnce 执行一轮自更新。
//
// 顺序：容器形态判定 → 拉清单 → 选择条目 → 下载 → 三重校验 → 备份 → 替换 → 退出。
// 任何一步失败都不会触碰当前二进制。
func (l *Loop) RunOnce(ctx context.Context) error {
	eff := l.effective()
	if !eff.Enabled {
		return nil
	}
	if reason := DetectContainerReason(l.fs); reason != "" {
		l.log.Warn("self-update refused in container environment", "reason", reason)
		_ = l.journal.Append(Event{Event: EventDeferred, Detail: "container environment (" + reason + "): upgrade must go through image rollout"})
		return nil
	}
	if strings.TrimSpace(l.cfg.ManifestURL) == "" {
		return errors.New("self_update.manifest_url is required")
	}

	manifest, err := l.fetchManifest(ctx)
	if err != nil {
		return err
	}

	blocked, err := l.store.Blocked()
	if err != nil {
		return err
	}
	decision := manifest.Select(SelectOptions{
		CurrentVersion: l.cfg.CurrentVersion,
		Channel:        eff.Channel,
		OS:             l.cfg.OS,
		Arch:           l.cfg.Arch,
		MaxVersion:     eff.MaxVersion,
		AllowDowngrade: l.cfg.AllowDowngrade,
		Blocked:        blocked,
	})
	if decision.Release == nil {
		l.log.Info("self-update: nothing to do", "reason", decision.Reason)
		_ = l.journal.Append(Event{Event: EventNoop, Channel: eff.Channel, Detail: decision.Reason})
		return nil
	}
	rel := decision.Release
	l.log.Info("self-update: release selected",
		"version", rel.Version, "reason", decision.Reason, "url", rel.URL)
	_ = l.journal.Append(Event{Event: EventSelected, ToVersion: rel.Version, SHA256: rel.SHA256,
		KeyID: rel.KeyID, Channel: eff.Channel, Detail: decision.Reason})

	dest := filepath.Join(l.store.StagingDir(), fmt.Sprintf("%s-%s.bin", rel.Version, shortHash(rel.SHA256)))
	_ = l.journal.Append(Event{Event: EventDownloading, ToVersion: rel.Version, SHA256: rel.SHA256})
	sum, err := l.dl.Download(ctx, rel.URL, dest, rel.Size)
	if err != nil {
		_ = l.journal.Append(Event{Event: EventDownloadFailed, ToVersion: rel.Version, SHA256: rel.SHA256, Detail: err.Error()})
		return err
	}

	if err := VerifySHA256File(dest, rel.SHA256); err != nil {
		_ = l.journal.Append(Event{Event: EventVerifyFailed, ToVersion: rel.Version, SHA256: rel.SHA256, Detail: err.Error()})
		return err
	}
	l.log.Info("self-update: artifact downloaded", "version", rel.Version, "sha256", sum)

	keyring, err := l.keys.Get()
	if err != nil {
		_ = l.journal.Append(Event{Event: EventSignatureRejected, ToVersion: rel.Version, Detail: err.Error()})
		return err
	}
	if err := VerifyReleaseSignature(*rel, keyring); err != nil {
		_ = l.journal.Append(Event{Event: EventSignatureRejected, ToVersion: rel.Version, SHA256: rel.SHA256, KeyID: rel.KeyID, Detail: err.Error()})
		return err
	}
	if err := VerifyBinaryShape(dest, l.cfg.Arch, rel.Size); err != nil {
		_ = l.journal.Append(Event{Event: EventVerifyFailed, ToVersion: rel.Version, SHA256: rel.SHA256, Detail: err.Error()})
		return err
	}

	if err := l.swapper.Backup(); err != nil {
		return err
	}
	pending := &Pending{
		FromVersion: l.cfg.CurrentVersion,
		ToVersion:   rel.Version,
		SHA256:      rel.SHA256,
		KeyID:       rel.KeyID,
		PrevPath:    l.cfg.PrevPath,
		InstalledAt: time.Now().Unix(),
		State:       PendingStatePending,
	}
	if err := l.store.SavePending(pending); err != nil {
		return err
	}
	if err := l.swapper.Replace(dest); err != nil {
		_ = l.store.RemovePending()
		return err
	}
	metrics.SelfupdateUpdatesTotal.Inc()
	l.log.Info("self-update: binary replaced, exiting for supervisor restart",
		"from", l.cfg.CurrentVersion, "to", rel.Version)
	_ = l.journal.Append(Event{Event: EventReplaced, FromVersion: l.cfg.CurrentVersion, ToVersion: rel.Version,
		SHA256: rel.SHA256, KeyID: rel.KeyID, Channel: eff.Channel})
	l.cfg.ExitFunc(0)
	return nil
}

// fetchManifest 拉取清单；拉取失败时回退到本地缓存（缓存条目同样带签名）。
func (l *Loop) fetchManifest(ctx context.Context) (*Manifest, error) {
	raw, err := l.httpGet(ctx, l.cfg.ManifestURL)
	if err == nil {
		m, perr := ParseManifest(raw)
		if perr != nil {
			_ = l.journal.Append(Event{Event: EventManifestFailed, Detail: perr.Error()})
			return nil, perr
		}
		_ = writeFileAtomic(l.store.ManifestPath(), raw, 0o644)
		_ = l.journal.Append(Event{Event: EventFetched, Channel: l.cfg.Channel, Detail: l.cfg.ManifestURL})
		return m, nil
	}

	cached, cerr := l.cachedManifest()
	if cerr != nil {
		_ = l.journal.Append(Event{Event: EventManifestFailed, Detail: err.Error()})
		return nil, err
	}
	l.log.Warn("self-update: using cached manifest", logx.ErrKey, err)
	_ = l.journal.Append(Event{Event: EventManifestFailed, Detail: "using cached manifest: " + err.Error()})
	return cached, nil
}

// cachedManifest 读取缓存清单；超过 7 天视为过期。
func (l *Loop) cachedManifest() (*Manifest, error) {
	raw, err := os.ReadFile(l.store.ManifestPath())
	if err != nil {
		return nil, fmt.Errorf("no cached manifest: %w", err)
	}
	m, err := ParseManifest(raw)
	if err != nil {
		return nil, err
	}
	if !m.GeneratedAt.IsZero() && time.Since(m.GeneratedAt) > 7*24*time.Hour {
		return nil, errors.New("cached manifest is expired")
	}
	return m, nil
}

// httpGet 发起一次 GET 请求并读取响应体。
func (l *Loop) httpGet(ctx context.Context, rawURL string) ([]byte, error) {
	resp, err := httpjson.DoRaw(ctx, l.client, httpjson.Request{
		Method: http.MethodGet,
		URL:    rawURL,
		Header: func(h http.Header) {
			if l.cfg.AuthToken != "" {
				h.Set("X-Agent-Token", l.cfg.AuthToken)
			}
		},
	}, 8<<20)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: unexpected status %d", rawURL, resp.StatusCode)
	}
	if resp.Truncated {
		return nil, fmt.Errorf("response exceeds %d bytes", 8<<20)
	}
	return resp.Body, nil
}

// readAllLimited 读取响应体，超过上限即失败（清单不该有几 MB）。
func readAllLimited(r io.Reader, limit int64) ([]byte, error) {
	out, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > limit {
		return nil, fmt.Errorf("response exceeds %d bytes", limit)
	}
	return out, nil
}

// shortHash 取摘要前 8 位用于文件名。
func shortHash(sum string) string {
	if len(sum) <= 8 {
		return sum
	}
	return sum[:8]
}
