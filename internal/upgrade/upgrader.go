package upgrade

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/selfupdate"
)

// UpgradeAction 是 proto/task/action.proto 中 UpgradeAction 的内存映射。
// 字段名与 proto 完全对应，使得未来切换为 proto.Marshal / Unmarshal
// 仅需一行代码改动。
//
// SHA256 / Size / Signature / KeyID 是 issue #4 的增量契约字段：控制面
// 未经 proto 变更即可通过任务 JSON 附带（router 用 json.Unmarshal 解码，
// 旧载荷缺省时为零值，行为向后兼容）。签名原文见 CanonicalUpgradePayload。
type UpgradeAction struct {
	ArtifactID    string `json:"artifact_id"`
	TargetVersion string `json:"target_version"`
	MD5           string `json:"md5"`
	ArtifactURL   string `json:"artifact_url,omitempty"`
	// SHA256 是制品的 sha256（hexdigest）。签名校验启用时必填并强制核对；
	// 未启用时携带即核对。
	SHA256 string `json:"sha256,omitempty"`
	// Size 是制品期望字节数；>0 时下载后强制核对。
	Size      int64  `json:"size,omitempty"`
	Signature string `json:"signature,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
}

// 在通过 Reporter 上传的 JSON 结果中携带的 status 字符串。它们是服务间
// 契约的一部分（task-manager 把 JSON 原文持久化到 task_targets.result），
// 必须保持稳定。
const (
	StatusOK            = "ok"
	StatusAlreadyLatest = "already_latest"
	StatusError         = "error"

	ReasonDownloadFailed = "download_failed"
	ReasonMD5Mismatch    = "md5_mismatch"
	ReasonReplaceFailed  = "replace_failed"
	ReasonInternal       = "internal_error"
	ReasonInProgress     = "upgrade_in_progress"
	// ReasonDeniedByPolicy 表示动作被节点本地策略拒绝（manage-agent#29）。
	// Detail 携带 "DENIED_BY_LOCAL_POLICY: <原因>: <详情>"。新增枚举，
	// 不改动既有取值；task-manager 侧未识别该 reason 时按错误处理即可。
	ReasonDeniedByPolicy = "denied_by_local_policy"

	// 以下为 issue #4 新增枚举：只增不改，task-manager 侧未识别时按错误处理。
	// ReasonSignatureMissing 表示节点配置了强制签名校验但动作未携带签名材料。
	ReasonSignatureMissing = "signature_missing"
	// ReasonSignatureInvalid 表示 key_id 不受信任/已吊销，或签名与载荷不匹配。
	ReasonSignatureInvalid = "signature_invalid"
	// ReasonSHA256Mismatch 表示制品 sha256 与动作声明不一致。
	ReasonSHA256Mismatch = "sha256_mismatch"

	// exitGracePeriod 是升级成功后调用 ExitFunc 前的确定性等待时间。
	// 用于给 reporter 刷写缓冲留出窗口（见 issue IK2CN1）。
	exitGracePeriod = 500 * time.Millisecond
)

// Report 是最终落到 task_targets.result（≤64KB）中的 JSON 信封。
// 形态映射 design.md §D3，刻意采用扁平 map 以便阅读 DB 的人能直接 grep。
type Report struct {
	Status     string `json:"status"`
	Version    string `json:"version,omitempty"`
	MD5        string `json:"md5,omitempty"`
	ReplacedAt int64  `json:"replaced_at,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// Reporter 是升级器按目标维度上报状态的下游接收方。它被抽出为接口，
// 这样上层接线（TASK_STATUS 帧 → Gateway → TaskManager.ReportTaskStatus）
// 可以在后续变更中分层接入而无需触及 Upgrader 的语义。
type Reporter interface {
	ReportTaskStatus(ctx context.Context, taskID string, agentID uint64, rpt Report) error
}

// LogReporter 是在尚未接入真实 Reporter 时使用的默认实现。它写一行
// 结构化的 INFO 日志，使运维仍能从 agent 日志中观察升级结果。
type LogReporter struct {
	Log logx.Logger
}

// ReportTaskStatus 把报告写到所配置的日志记录器。
func (r *LogReporter) ReportTaskStatus(_ context.Context, taskID string, agentID uint64, rpt Report) error {
	if r == nil || r.Log == nil {
		return nil
	}
	r.Log.Info("upgrade report",
		"task_id", taskID,
		"agent_id", agentID,
		"status", rpt.Status,
		"version", rpt.Version,
		"md5", rpt.MD5,
		"reason", rpt.Reason,
		"detail", rpt.Detail,
		"replaced_at", rpt.ReplacedAt)
	return nil
}

// Config 汇总 Upgrader 在运行时所需的可调参数。
type Config struct {
	// AgentID 会在每个 TaskStatusRpt 中回填。
	AgentID uint64
	// ExecutablePath 是 agent 二进制的绝对路径；测试可以覆盖为临时
	// 文件。为空时在 Execute 中惰性使用 os.Executable() 的结果。
	ExecutablePath string
	// TempSuffix 追加在 ExecutablePath 后形成下载目标（默认 ".new"）。
	// 与 ExecutablePath 同目录以便 os.Rename 留在同一文件系统（原子）。
	TempSuffix string
	// DownloadTimeout 限制 ArtifactClient.DownloadChunks 调用的耗时。
	// 0 表示不再额外加超时。
	DownloadTimeout time.Duration
	// ExitFunc 在二进制成功替换后被调用；随后由 supervisor 重启进程。
	// 测试注入一个 no-op。
	ExitFunc func(code int)

	// --- issue #4：签名校验与回滚 ---

	// KeysFile 是受信任的 ed25519 公钥集合（PEM，可含多把公钥）；
	// RevokedKeysFile 是吊销列表（每行一个 key_id）。两者为空时探测
	// 二进制同目录的 upgrade-keys.pem；仍不存在则退回 MD5/SHA256 完整性
	// 校验（无签名），并在每次升级时留下 WARN 审计日志。
	KeysFile        string
	RevokedKeysFile string
	// RequireSignature 为 true 时，没有公钥集合也拒绝无签名动作
	// （fail closed）；为 false 时仅在公钥集合可用时强制校验。
	RequireSignature bool
	// StateDir 保存 pending 状态与审计事件流水；为空时取二进制所在目录。
	StateDir string
}

// MetaResult 是制品元数据查询结果。
type MetaResult struct {
	Exists     bool
	Size       int64
	ArtifactID string
}

// ArtifactClient 是 Upgrader 的制品下载抽象（原 TCP 帧实现已随兼容面
// 下线移除；HTTP 模式的升级执行在 httpreport/ops_exec.go 内联完成，
// 本接口保留以支撑 Upgrader 与其表驱动测试）。
type ArtifactClient interface {
	QueryByMD5(ctx context.Context, md5 string) (MetaResult, error)
	DownloadChunks(ctx context.Context, md5, artifactID string, w io.Writer) error
}

// Upgrader 执行升级五步流程（CheckVersion → Download → Verify →
// Replace → Report）。同一个 Upgrader 实例必须把它的 Execute 调用
// 串行化；agent 级别的 router 通过一个 in-flight 标志强制这一点。
type Upgrader struct {
	client   ArtifactClient
	reporter Reporter
	log      logx.Logger
	cfg      Config

	// keyring 在首次 Execute 时惰性加载（ExecPath 解析后才知道默认探测路径）。
	keyring *selfupdate.KeyringStore
	// recoverOnce 保证 pending 对账在每个 Upgrader 实例上只跑一次。
	recoverOnce sync.Once

	inFlight atomic.Bool
	// executablePathFn 供测试在不修改 Config 结构的前提下打桩 os.Executable。
	executablePathFn func() (string, error)
}

// NewUpgrader 构造一个生产环境 Upgrader。调用方负责保证 client 与
// reporter 非 nil。
func NewUpgrader(client ArtifactClient, reporter Reporter, cfg Config, log logx.Logger) *Upgrader {
	if log == nil {
		log = logx.Nop()
	}
	if cfg.TempSuffix == "" {
		cfg.TempSuffix = ".new"
	}
	if cfg.ExitFunc == nil {
		cfg.ExitFunc = os.Exit
	}
	u := &Upgrader{
		client:           client,
		reporter:         reporter,
		log:              log,
		cfg:              cfg,
		executablePathFn: os.Executable,
	}
	return u
}

// Execute 为单个 UpgradeAction 执行升级流程。可以从 action router
// 派生的 goroutine 中调用。并发的 Execute 调用会以 ReasonInProgress
// 被拒绝。
//
// 流程（issue #4 之后）：对账上次升级 → 签名校验（公钥集合可用即强制）
// → CheckVersion → Download → Verify（md5 + sha256 + size）→ 备份回滚点
// → Replace → 失败自动恢复 → 落 pending 与审计 → Report + Exit。
func (u *Upgrader) Execute(ctx context.Context, taskID string, action UpgradeAction) error {
	if !u.inFlight.CompareAndSwap(false, true) {
		u.report(ctx, taskID, Report{
			Status: StatusError,
			Reason: ReasonInProgress,
		})
		return errors.New("upgrade already in progress")
	}
	defer u.inFlight.Store(false)

	if action.MD5 == "" {
		u.report(ctx, taskID, Report{
			Status: StatusError,
			Reason: ReasonInternal,
			Detail: "UpgradeAction requires md5",
		})
		return errors.New("UpgradeAction requires md5")
	}

	execPath, err := u.resolveExecPath()
	if err != nil {
		u.report(ctx, taskID, Report{
			Status: StatusError,
			Reason: ReasonInternal,
			Detail: "resolve executable: " + err.Error(),
		})
		return err
	}

	// ---------------- 0. 对账上次升级 ----------------
	u.recoverOnce.Do(func() {
		res, rerr := ReconcilePending(ReconcileConfig{
			ExecPath: execPath,
			StateDir: u.stateDir(execPath),
			Log:      u.log,
		})
		if rerr != nil {
			u.log.Warn("upgrade pending reconcile failed", logx.ErrKey, rerr)
			return
		}
		if res.Pending != nil {
			u.log.Info("upgrade pending reconciled",
				"reason", res.Reason,
				"rolled_back", res.RolledBack,
				"confirmed", res.Confirmed)
		}
	})
	if err := u.loadKeyring(execPath); err != nil {
		return u.reportErr(ctx, taskID, ReasonInternal, "load upgrade keys: "+err.Error())
	}

	// ---------------- 0b. 签名校验 ----------------
	// 公钥集合可用（显式配置或默认路径存在）即强制：缺材料 / key 不受信任 /
	// 签名不匹配一律拒绝，节点版本不变，并留下审计回执。
	if u.signatureRequired() && !action.SignedAction() {
		return u.reportErr(ctx, taskID, ReasonSignatureMissing,
			"upgrade action must carry signature/key_id (enforced by node keyring)")
	}
	if action.SignedAction() {
		if err := u.verifyActionSignature(action); err != nil {
			u.log.Warn("upgrade signature rejected",
				"task_id", taskID, "key_id", action.KeyID, logx.ErrKey, err)
			return u.reportErr(ctx, taskID, ReasonSignatureInvalid, err.Error())
		}
	}

	// ---------------- 1. CheckVersion ----------------
	localMD5, err := fileMD5(execPath)
	if err != nil {
		// 缺失二进制在操作系统层面是致命错误，但对升级流程而言不是——
		// 我们仍然尝试下载并替换。
		u.log.Warn("local binary md5 failed; proceeding with download",
			"path", execPath, logx.ErrKey, err)
	}
	if localMD5 != "" && localMD5 == action.MD5 {
		u.log.Info("agent already at target version",
			"md5", action.MD5,
			"target_version", action.TargetVersion)
		return u.report(ctx, taskID, Report{
			Status:  StatusAlreadyLatest,
			Version: action.TargetVersion,
			MD5:     action.MD5,
		})
	}

	// ---------------- 2. Download ----------------
	tmpPath := execPath + u.cfg.TempSuffix
	// 打开前清理上次失败运行残留的部分文件。
	_ = os.Remove(tmpPath)
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return u.reportErr(ctx, taskID, ReasonInternal, "open temp: "+err.Error())
	}
	dlCtx := ctx
	if u.cfg.DownloadTimeout > 0 {
		var cancel context.CancelFunc
		dlCtx, cancel = context.WithTimeout(ctx, u.cfg.DownloadTimeout)
		defer cancel()
	}
	dlErr := u.client.DownloadChunks(dlCtx, action.MD5, action.ArtifactID, f)
	// 在校验/重命名前关闭文件，使 Windows 风格的语义也能安全运行。
	_ = f.Close()
	if dlErr != nil {
		_ = os.Remove(tmpPath)
		return u.reportErr(ctx, taskID, ReasonDownloadFailed, dlErr.Error())
	}

	// ---------------- 3. Verify ----------------
	got, err := fileMD5(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return u.reportErr(ctx, taskID, ReasonInternal, "verify md5: "+err.Error())
	}
	if got != action.MD5 {
		_ = os.Remove(tmpPath)
		return u.reportErr(ctx, taskID, ReasonMD5Mismatch,
			fmt.Sprintf("expected %s, got %s", action.MD5, got))
	}
	// sha256：携带即核对；签名校验启用时必填（签名原文包含 sha256，
	// 缺失会削弱签名意义）。MD5 仅作传输完整性兜底，密码学完整性以
	// sha256 + ed25519 签名为准。
	wantSHA := strings.ToLower(strings.TrimSpace(action.SHA256))
	if wantSHA == "" && u.signatureRequired() {
		_ = os.Remove(tmpPath)
		return u.reportErr(ctx, taskID, ReasonSignatureMissing,
			"sha256 is required for signed upgrades")
	}
	if wantSHA != "" {
		if err := selfupdate.VerifySHA256File(tmpPath, wantSHA); err != nil {
			_ = os.Remove(tmpPath)
			return u.reportErr(ctx, taskID, ReasonSHA256Mismatch, err.Error())
		}
	}
	if action.Size > 0 {
		if st, stErr := os.Stat(tmpPath); stErr != nil {
			_ = os.Remove(tmpPath)
			return u.reportErr(ctx, taskID, ReasonInternal, "stat temp: "+stErr.Error())
		} else if st.Size() != action.Size {
			_ = os.Remove(tmpPath)
			return u.reportErr(ctx, taskID, ReasonSHA256Mismatch,
				fmt.Sprintf("size mismatch: got %d want %d", st.Size(), action.Size))
		}
	}

	// ---------------- 4. 备份回滚点 + Replace ----------------
	// 没有回滚点的升级不允许进行：备份失败直接拒绝，当前版本不受影响。
	rollbackPath := execPath + RollbackSuffix
	rollbackMD5, bkErr := backupRollbackPoint(execPath, rollbackPath)
	if bkErr != nil {
		_ = os.Remove(tmpPath)
		return u.reportErr(ctx, taskID, ReasonReplaceFailed, "backup rollback point: "+bkErr.Error())
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		_ = os.Remove(tmpPath)
		return u.reportErr(ctx, taskID, ReasonReplaceFailed, "chmod: "+err.Error())
	}
	sw := &selfupdate.Swapper{ExecPath: execPath, PrevPath: rollbackPath}
	if err := sw.Replace(tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return u.reportErr(ctx, taskID, ReasonReplaceFailed, "replace: "+err.Error())
	}
	// 替换后复核磁盘上的二进制确实是目标版本；不符则当场回滚，
	// 节点不停留在中间状态。
	nowMD5, postErr := fileMD5(execPath)
	if postErr != nil || nowMD5 != action.MD5 {
		detail := fmt.Sprintf("post-replace md5 mismatch: got %s want %s (err=%v)", nowMD5, action.MD5, postErr)
		if rbErr := rollbackNow(execPath, rollbackPath, rollbackMD5); rbErr != nil {
			detail += "; rollback failed: " + rbErr.Error()
			u.log.Error("upgrade rollback failed", "task_id", taskID, logx.ErrKey, rbErr)
		} else {
			detail += "; rolled back to previous version"
		}
		u.journalEvent(execPath, selfupdate.EventRolledBack, action, detail)
		return u.reportErr(ctx, taskID, ReasonReplaceFailed, detail)
	}

	// ---------------- 5. 落 pending + 审计 ----------------
	stateDir := u.stateDir(execPath)
	pending := &PendingUpgrade{
		TaskID:       taskID,
		ArtifactID:   action.ArtifactID,
		ToVersion:    action.TargetVersion,
		MD5:          action.MD5,
		SHA256:       wantSHA,
		RollbackPath: rollbackPath,
		RollbackMD5:  rollbackMD5,
		ReplacedAt:   nowUnix(),
		State:        PendingStatePending,
	}
	if err := SavePending(stateDir, pending); err != nil {
		// pending 落盘失败只影响「下次启动的对账」，不影响本次已验证的
		// 替换结果；记审计后继续。
		u.log.Warn("save upgrade pending failed", logx.ErrKey, err)
	}
	u.journalEvent(execPath, selfupdate.EventReplaced, action,
		fmt.Sprintf("rollback point %s (md5 %s)", rollbackPath, rollbackMD5))

	// ---------------- 6. Report + Exit ----------------
	if rerr := u.report(ctx, taskID, Report{
		Status:     StatusOK,
		Version:    action.TargetVersion,
		MD5:        action.MD5,
		ReplacedAt: pending.ReplacedAt,
	}); rerr != nil {
		// 报告失败仅记录日志，不会回滚替换——supervisor 反正会重启
		// 我们，下一次心跳/任务也能体现新版本。
		u.log.Warn("upgrade report failed", logx.ErrKey, rerr)
	}

	u.log.Info("agent binary replaced; exiting for supervisor restart",
		"path", execPath,
		"version", action.TargetVersion,
		"md5", action.MD5,
		"rollback_point", rollbackPath)
	// 给 reporter 确定性时间冲刷缓冲后再退出。
	// 原实现在 goroutine 中立即调用 ExitFunc（默认 os.Exit），os.Exit 会终止所有
	// goroutine 且不保证 defer 执行，reporter 缓冲实际来不及刷写（见 issue IK2CN1）。
	// 改用 time.AfterFunc 延迟退出：Execute 仍立即返回 nil 不阻塞调用方，但退出时机
	// 确定推迟 exitGracePeriod，给 reporter 刷写缓冲留出窗口。
	time.AfterFunc(exitGracePeriod, func() { u.cfg.ExitFunc(0) })
	return nil
}

// stateDir 返回 pending 与审计流水的目录：显式配置优先，缺省为二进制
// 所在目录（与 TempSuffix 的落盘位置一致，不新增可写目录假设）。
func (u *Upgrader) stateDir(execPath string) string {
	if u.cfg.StateDir != "" {
		return u.cfg.StateDir
	}
	return filepath.Dir(execPath)
}

// loadKeyring 在 ExecPath 解析后惰性加载公钥集合提供方。
func (u *Upgrader) loadKeyring(execPath string) error {
	if u.keyring != nil {
		return nil
	}
	ks, err := loadKeyring(u.cfg.KeysFile, u.cfg.RevokedKeysFile, filepath.Dir(execPath))
	if err != nil {
		return err
	}
	u.keyring = ks
	if ks == nil && !u.cfg.RequireSignature {
		u.log.Warn("no upgrade signing keys configured; signature verification unavailable (md5/sha256 integrity only)",
			"expected_keys", filepath.Join(filepath.Dir(execPath), DefaultKeysFilename))
	}
	return nil
}

// journalEvent 追加一条升级审计事件；失败只记日志（审计尽力而为，
// 不能阻塞升级主链路）。
func (u *Upgrader) journalEvent(execPath, event string, action UpgradeAction, detail string) {
	j := &selfupdate.Journal{Path: filepath.Join(u.stateDir(execPath), JournalFilename)}
	if err := j.Append(selfupdate.Event{
		Event:       event,
		FromVersion: "",
		ToVersion:   action.TargetVersion,
		SHA256:      strings.ToLower(strings.TrimSpace(action.SHA256)),
		KeyID:       action.KeyID,
		Detail:      detail,
	}); err != nil {
		u.log.Warn("append upgrade journal event failed", "event", event, logx.ErrKey, err)
	}
}

// -----------------------------------------------------------------------------
// 内部辅助函数
// -----------------------------------------------------------------------------

func (u *Upgrader) resolveExecPath() (string, error) {
	if u.cfg.ExecutablePath != "" {
		return u.cfg.ExecutablePath, nil
	}
	p, err := u.executablePathFn()
	if err != nil {
		return "", err
	}
	return filepath.Clean(p), nil
}

func (u *Upgrader) reportErr(ctx context.Context, taskID, reason, detail string) error {
	_ = u.report(ctx, taskID, Report{
		Status: StatusError,
		Reason: reason,
		Detail: detail,
	})
	return fmt.Errorf("upgrade %s: %s", reason, detail)
}

func (u *Upgrader) report(ctx context.Context, taskID string, rpt Report) error {
	if u.reporter == nil {
		return nil
	}
	return u.reporter.ReportTaskStatus(ctx, taskID, u.cfg.AgentID, rpt)
}

// fileMD5 计算 path 指向文件的十六进制 md5。文件不存在时返回
// ("", os.ErrNotExist)。
func fileMD5(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// FileMD5 是 fileMD5 的导出形态，供 HTTP 运维通道（internal/httpreport）
// 复用同一摘要实现核对回滚点。
func FileMD5(path string) (string, error) {
	return fileMD5(path)
}

// -----------------------------------------------------------------------------
// 暴露给 action router 与需要观察 Report 线上形态的测试使用的 JSON 辅助函数。
// -----------------------------------------------------------------------------

// MarshalReport 把 rpt 编码为存入 task_targets.result 的精确字节。
// 作为包级辅助函数，避免各调用点（router_test、upgrader_test）各自
// 重新实现字段布局。
func MarshalReport(rpt Report) ([]byte, error) {
	return json.Marshal(rpt)
}

// UnmarshalReport 是 MarshalReport 的反函数。
func UnmarshalReport(b []byte) (Report, error) {
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return Report{}, err
	}
	return r, nil
}
