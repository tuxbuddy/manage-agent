package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/protect"
	"github.com/tuxbuddy/manage-agent/internal/selfupdate"
)

// 升级失败自动回滚（issue #4）。
//
// 每次替换二进制前先把当前版本备份为回滚点（selfupdate.Swapper，同目录
// 原子复制），并把「已替换、待确认」的意图写进 pending 状态文件；进程
// 下一次拉起后由 ReconcilePending 对账：
//   - 当前二进制 == pending.MD5 → 新版本已成功运行，确认升级；
//   - 当前二进制 == 回滚点 MD5 → 升级没有留存（替换未完成或 supervisor
//     恢复了旧版本），标记已回滚；
//   - 当前二进制不可读且存在回滚点 → 自动回滚；
//   - 其余（外部改动）→ 只记审计，不与运维人工操作对抗。
//
// 替换路径上的任何失败（rename 失败、替换后摘要不匹配）都会当场自动
// 恢复回滚点后再返回错误，节点绝不停留在中间状态。

// pending 状态取值。取值是状态文件契约的一部分，只增不改。
const (
	// PendingStatePending 表示「二进制已替换，等待下一次启动确认」。
	PendingStatePending = "pending"
	// PendingStateRolledBack 表示「这次升级已回滚/未留存」，对账时跳过。
	PendingStateRolledBack = "rolled_back"
)

// PendingUpgrade 是一次未完成升级的意图记录，兼带回滚元数据与追溯信息。
type PendingUpgrade struct {
	TaskID       string `json:"task_id,omitempty"`
	ArtifactID   string `json:"artifact_id,omitempty"`
	FromVersion  string `json:"from_version,omitempty"`
	ToVersion    string `json:"to_version"`
	MD5          string `json:"md5"`
	SHA256       string `json:"sha256,omitempty"`
	RollbackPath string `json:"rollback_path"`
	RollbackMD5  string `json:"rollback_md5,omitempty"`
	ReplacedAt   int64  `json:"replaced_at"`
	State        string `json:"state"`
}

// PendingFilename 是状态文件名（位于 StateDir 下）。
const PendingFilename = "upgrade-pending.json"

// JournalFilename 是升级审计事件流水（JSONL）文件名。
const JournalFilename = "upgrade-events.jsonl"

// RollbackSuffix 是回滚点文件后缀（与二进制同目录，保证 rename 原子）。
const RollbackSuffix = ".rollback"

// pendingPath 返回状态文件完整路径。
func pendingPath(stateDir string) string {
	return filepath.Join(stateDir, PendingFilename)
}

// SavePending 原子写入 pending 状态文件。
func SavePending(stateDir string, p *PendingUpgrade) error {
	if p == nil {
		return errors.New("pending upgrade is required")
	}
	if p.State == "" {
		p.State = PendingStatePending
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	// 任务通道的 StateDir 默认是二进制同目录（被 chattr +i 锁住），
	// 写状态文件必须走可写窗口；数据目录上窗口是纯 no-op。
	path := pendingPath(stateDir)
	return protect.WithWriteWindow(filepath.Dir(path), nil, func() error {
		return writeFileAtomic(path, raw, 0o600)
	})
}

// LoadPending 读取 pending；不存在时返回 (nil, nil)。
func LoadPending(stateDir string) (*PendingUpgrade, error) {
	raw, err := os.ReadFile(pendingPath(stateDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var p PendingUpgrade
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("parse %s: %w", PendingFilename, err)
	}
	return &p, nil
}

// RemovePending 删除 pending 状态文件（升级确认成功等场景）。
func RemovePending(stateDir string) error {
	err := protect.WithWriteWindow(stateDir, nil, func() error {
		err := os.Remove(pendingPath(stateDir))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	})
	return err
}

// writeFileAtomic 先写 tmp 再 rename，避免读方看到半截状态文件。
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// ReconcileConfig 是启动/升级前对账的入参。
type ReconcileConfig struct {
	// ExecPath 是当前运行二进制的绝对路径；为空时用 os.Executable()。
	ExecPath string
	// StateDir 是 pending 与审计流水的目录。
	StateDir string
	// Log 为 nil 时静默。
	Log logx.Logger
}

// ReconcileResult 汇总对账动作。
type ReconcileResult struct {
	// Pending 是涉及的记录（可能为 nil）。
	Pending *PendingUpgrade
	// RolledBack 为 true 表示本次对账恢复了旧版本二进制。
	RolledBack bool
	// Confirmed 为 true 表示新版本被确认成功。
	Confirmed bool
	// Reason 描述判定依据，用于日志与审计。
	Reason string
}

// ReconcilePending 对账上次升级留下的 pending 记录（语义见包内
// 「升级失败自动回滚」注释）。返回的 error 只代表对账本身失败；
// 升级未留存属于正常结果，不返回 error。
func ReconcilePending(cfg ReconcileConfig) (ReconcileResult, error) {
	result := ReconcileResult{}
	if cfg.StateDir == "" {
		return result, errors.New("reconcile: state dir is required")
	}
	p, err := LoadPending(cfg.StateDir)
	if err != nil || p == nil {
		return result, err
	}
	result.Pending = p
	if p.State == PendingStateRolledBack {
		result.Reason = "already_rolled_back"
		return result, nil
	}
	log := cfg.Log
	if log == nil {
		log = logx.Nop()
	}
	journal := &selfupdate.Journal{Path: filepath.Join(cfg.StateDir, JournalFilename)}

	execPath := cfg.ExecPath
	if execPath == "" {
		execPath, err = os.Executable()
		if err != nil {
			return result, fmt.Errorf("resolve executable: %w", err)
		}
	}
	sw := &selfupdate.Swapper{ExecPath: execPath, PrevPath: p.RollbackPath}

	curMD5, curErr := fileMD5(execPath)
	// 任务通道只登记 MD5，HTTP 通道只登记 SHA256：按登记了哪个摘要比对。
	curSHA := ""
	if curErr == nil && p.SHA256 != "" {
		curSHA, _ = fileSHA256(execPath)
	}
	matchesTarget := (p.MD5 != "" && curErr == nil && curMD5 == p.MD5) ||
		(p.SHA256 != "" && curErr == nil && curSHA == p.SHA256)
	matchesRollback := curErr == nil && p.RollbackMD5 != "" && curMD5 == p.RollbackMD5
	switch {
	case curErr != nil:
		// 当前二进制读不到：能恢复就恢复，恢复不了也要把状态讲清楚。
		if _, stErr := os.Stat(p.RollbackPath); stErr == nil {
			if rbErr := sw.Rollback(); rbErr != nil {
				return result, fmt.Errorf("rollback after unreadable binary: %w", rbErr)
			}
			result.RolledBack = true
			result.Reason = "current binary unreadable; restored rollback point"
			_ = journal.Append(selfupdate.Event{Event: selfupdate.EventRolledBack,
				FromVersion: p.FromVersion, ToVersion: p.ToVersion, SHA256: p.SHA256, Detail: result.Reason})
		} else {
			result.Reason = "current binary unreadable and no rollback point; marking rolled back"
			_ = journal.Append(selfupdate.Event{Event: selfupdate.EventVerifyFailed,
				FromVersion: p.FromVersion, ToVersion: p.ToVersion, Detail: result.Reason})
		}
		_ = markRolledBack(cfg.StateDir, p)
		log.Warn("upgrade pending reconciled", "reason", result.Reason, "to_version", p.ToVersion)

	case matchesTarget:
		// 新版本正在运行（进程能跑到这里本身就是一次启动自检），确认升级。
		result.Confirmed = true
		result.Reason = "health confirmed: running binary matches pending upgrade"
		if err := RemovePending(cfg.StateDir); err != nil {
			return result, err
		}
		_ = journal.Append(selfupdate.Event{Event: selfupdate.EventSucceeded,
			FromVersion: p.FromVersion, ToVersion: p.ToVersion, SHA256: p.SHA256, Detail: "health confirmed"})
		log.Info("upgrade confirmed", "to_version", p.ToVersion, "md5", p.MD5)

	case matchesRollback:
		// 升级没有留存，节点已经在上一版本上运行。
		result.RolledBack = true
		result.Reason = "running binary already at previous version"
		_ = markRolledBack(cfg.StateDir, p)
		_ = journal.Append(selfupdate.Event{Event: selfupdate.EventRolledBack,
			FromVersion: p.FromVersion, ToVersion: p.ToVersion, SHA256: p.SHA256, Detail: result.Reason})
		log.Warn("upgrade did not stick; already back at previous version",
			"to_version", p.ToVersion)

	default:
		// 当前二进制既不是升级目标也不是回滚点：外部（运维/其他通道）改过
		// 二进制。不自动回滚与人工操作对抗，只清状态并留审计。
		result.Reason = "binary changed outside this upgrade; dropping pending record"
		_ = markRolledBack(cfg.StateDir, p)
		_ = journal.Append(selfupdate.Event{Event: selfupdate.EventVerifyFailed,
			FromVersion: p.FromVersion, ToVersion: p.ToVersion, Detail: result.Reason})
		log.Warn("upgrade pending dropped", "reason", result.Reason, "to_version", p.ToVersion)
	}
	return result, nil
}

// markRolledBack 把 pending 标记为已回滚（保留追溯信息）。
func markRolledBack(stateDir string, p *PendingUpgrade) error {
	p.State = PendingStateRolledBack
	return SavePending(stateDir, p)
}

// backupRollbackPoint 把当前二进制备份为回滚点，返回回滚点路径与摘要。
// 目录不可写或备份失败时返回错误——没有回滚点的升级不允许进行。
func backupRollbackPoint(execPath, rollbackPath string) (string, error) {
	sw := &selfupdate.Swapper{ExecPath: execPath, PrevPath: rollbackPath}
	if err := sw.Backup(); err != nil {
		return "", err
	}
	md5, err := fileMD5(rollbackPath)
	if err != nil {
		return "", fmt.Errorf("verify rollback point: %w", err)
	}
	return md5, nil
}

// fileSHA256 计算 path 指向文件的十六进制 sha256。
func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// rollbackNow 用回滚点恢复当前二进制。恢复后核对摘要，确保节点
// 回到确切的上一版本而不是半截文件。
func rollbackNow(execPath, rollbackPath, wantMD5 string) error {
	sw := &selfupdate.Swapper{ExecPath: execPath, PrevPath: rollbackPath}
	if err := sw.Rollback(); err != nil {
		return err
	}
	if wantMD5 == "" {
		return nil
	}
	got, err := fileMD5(execPath)
	if err != nil {
		return fmt.Errorf("verify rolled-back binary: %w", err)
	}
	if got != wantMD5 {
		return fmt.Errorf("rolled-back binary md5 mismatch: got %s want %s", got, wantMD5)
	}
	return nil
}

// nowUnix 供测试替换的取时函数。
var nowUnix = func() int64 { return time.Now().Unix() }
