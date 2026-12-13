// Package reconcile 实现配置的声明式对账（manage-agent#28）。
//
// 一次性下发语义的缺口：控制面推一帧、节点写盘/热生效，之后不复核。
// 本包把「控制面期望状态」与「节点实际状态」的收敛变成节点侧持续职责：
//   - 期望状态记录在意图日志（Journal）：CMD_CONFIG_PUSH 收到即落盘，
//     进程在任何时点崩溃都不会丢失「该生效而没生效」的变更；
//   - Reconciler 周期性比较 期望 vs 实际，必要时重放 apply；
//   - 磁盘被本地篡改 / 部分写入 / 损坏时，从内存生效态恢复磁盘；
//   - 断线恢复（重连）与进程重启时立即强制对账一次，补齐错过的变更；
//   - 被拒的期望配置按退避自动重试，控制面修复（版本变化）后立即重试。
//
// 与任务域的关系（补偿决策口径，见 docs/config-apply.md §7）：agent 侧
// 从意图日志自愈并把记录标记为 reconciled；控制面重复下发同一版本是
// 幂等重放（unchanged=true，不产生额外副作用），因此「标记 reconciled」
// 与「控制面 re-dispatch」可以并存，互不产生重复副作用。
package reconcile

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// DesiredRecord 是意图日志中的一条「控制面期望」记录。
type DesiredRecord struct {
	// Version 是期望配置的规范化版本号（config.CanonicalVersion）。
	Version string `json:"version"`
	// Raw 是期望配置的原始字节（CMD_CONFIG_PUSH inline 载荷，<=16KiB）。
	Raw []byte `json:"raw"`
	// FirstSeen 是首次收到该期望的时间。
	FirstSeen time.Time `json:"first_seen"`
	// State 是记录状态：pending（尚未生效）或 reconciled（已生效）。
	// REJECTED 不单独成态：被拒的期望仍是 pending（带 LastError），
	// 由 Reconciler 按退避重试或等待控制面修复。
	State string `json:"state"`
	// Attempts 是已尝试应用的总次数（含被拒），供控制面诊断。
	Attempts int `json:"attempts,omitempty"`
	// LastError 是最近一次被拒的原因。
	LastError string `json:"last_error,omitempty"`
	// ReconciledAt 是确认生效的时间（State=reconciled 时有值）。
	ReconciledAt time.Time `json:"reconciled_at,omitempty"`
}

// 意图日志记录状态。只增不改。
const (
	// RecordStatePending 表示期望尚未在节点上生效。
	RecordStatePending = "pending"
	// RecordStateReconciled 表示期望已经生效（APPLIED / PENDING_RESTART）。
	RecordStateReconciled = "reconciled"
)

// Journal 是期望状态的持久化意图日志（单条记录，覆盖式更新）：
// <dir>/desired.json，原子写（tmp + rename）。
//
// 职责边界：CMD_CONFIG_PUSH 在调用 Apply **之前**先 RecordDesired ——
// 进程在「收到期望」与「apply 完成」之间任何一点崩溃，重启后的对账都
// 能从这里补齐（backfill）。
type Journal struct {
	mu  sync.Mutex
	dir string
	log logger
}

// logger 是 Journal 需要的最小日志能力（logx.Logger 的窄化，便于测试桩）。
type logger interface {
	Warn(msg string, args ...any)
	Info(msg string, args ...any)
}

// NewJournal 构造意图日志。dir 不存在时在写入时创建。
func NewJournal(dir string, log logger) *Journal {
	return &Journal{dir: dir, log: log}
}

func (j *Journal) path() string {
	return filepath.Join(j.dir, "desired.json")
}

// RecordDesired 记录一条新期望（覆盖旧记录）：计算规范化版本号后以
// pending 态原子落盘。记录失败只告警不阻断下发主链路（对账是自愈
// 机制，不能反过来卡死配置下发）。
func (j *Journal) RecordDesired(raw []byte) {
	rec := DesiredRecord{Raw: append([]byte(nil), raw...), FirstSeen: time.Now(), State: RecordStatePending}
	if cfg, err := config.Parse(raw); err == nil {
		rec.Version = config.CanonicalVersion(cfg)
	} else {
		// 解析不过的期望也照实记录：版本留空，Reconciler 会把它当
		// parse 类永久拒绝（等控制面修复，不做无谓重试）。
		rec.Version = ""
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.saveLocked(&rec); err != nil {
		j.log.Warn("reconcile journal: record desired failed", "error", err.Error())
	}
}

// Pending 返回当前未生效的期望记录；没有未生效记录时返回 nil。
func (j *Journal) Pending() (*DesiredRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	rec, err := j.loadLocked()
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.State != RecordStatePending {
		return nil, nil
	}
	return rec, nil
}

// MarkResult 按应用结果推进记录状态：
//   - APPLIED / PENDING_RESTART → reconciled（PENDING_RESTART 的剩余字段
//     重启后自然齐平，不需要对账重放）；
//   - REJECTED → 保持 pending，累加 Attempts 并记录原因（供退避重试与诊断）。
func (j *Journal) MarkResult(res config.ApplyResult) {
	j.mu.Lock()
	defer j.mu.Unlock()
	rec, err := j.loadLocked()
	if err != nil || rec == nil {
		return
	}
	switch res.Status {
	case config.ApplyStatusApplied, config.ApplyStatusPendingRestart:
		rec.State = RecordStateReconciled
		rec.ReconciledAt = time.Now()
		rec.LastError = ""
	default:
		rec.Attempts++
		rec.LastError = res.Reason
	}
	if err := j.saveLocked(rec); err != nil {
		j.log.Warn("reconcile journal: mark result failed", "error", err.Error())
	}
}

// loadLocked 读取记录；文件不存在返回 (nil, nil)。
func (j *Journal) loadLocked() (*DesiredRecord, error) {
	raw, err := os.ReadFile(j.path())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read desired journal: %w", err)
	}
	var rec DesiredRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("parse desired journal: %w", err)
	}
	return &rec, nil
}

// saveLocked 原子写记录（tmp + rename）。
func (j *Journal) saveLocked(rec *DesiredRecord) error {
	if err := os.MkdirAll(j.dir, 0o755); err != nil {
		return fmt.Errorf("mkdir reconcile dir: %w", err)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal desired record: %w", err)
	}
	path := j.path()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write tmp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}
