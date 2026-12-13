package selfupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// pending / success 状态常量。
const (
	// PendingStatePending 表示"二进制已替换，等待启动期健康确认"。
	PendingStatePending = "pending"
	// PendingStateRolledBack 表示"这次升级已经回滚过"，之后不再累加启动次数。
	PendingStateRolledBack = "rolled_back"
)

// Pending 是一次未完成升级的意图记录。
//
// 它同时承担两个职责：回滚所需的元数据（prev_path、from/to 版本），
// 以及崩溃循环判定所需的启动计数（attempts）。
type Pending struct {
	FromVersion string `json:"from_version"`
	ToVersion   string `json:"to_version"`
	SHA256      string `json:"sha256"`
	KeyID       string `json:"key_id"`
	PrevPath    string `json:"prev_path"`
	InstalledAt int64  `json:"installed_at"`
	Attempts    int    `json:"attempts"`
	State       string `json:"state"`
}

// blockedRecord 是熔断列表里的一条记录。
type blockedRecord struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Reason  string `json:"reason"`
	Time    int64  `json:"time"`
}

// Store 管理自更新目录下的状态文件。
type Store struct {
	Dir string
}

// PendingPath 是 pending.json 的路径。
func (s *Store) PendingPath() string { return filepath.Join(s.Dir, "pending.json") }

// SuccessPath 是 success.json 的路径。
func (s *Store) SuccessPath() string { return filepath.Join(s.Dir, "success.json") }

// BlockedPath 是 blocked.json 的路径。
func (s *Store) BlockedPath() string { return filepath.Join(s.Dir, "blocked.json") }

// ManifestPath 是清单缓存的路径。
func (s *Store) ManifestPath() string { return filepath.Join(s.Dir, "manifest.json") }

// StagingDir 是下载暂存目录。
func (s *Store) StagingDir() string { return filepath.Join(s.Dir, "staging") }

// LoadPending 读取 pending；不存在时返回 (nil, nil)。
func (s *Store) LoadPending() (*Pending, error) {
	raw, err := os.ReadFile(s.PendingPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var p Pending
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("parse pending.json: %w", err)
	}
	return &p, nil
}

// SavePending 原子写入 pending.json。
func (s *Store) SavePending(p *Pending) error {
	if p == nil {
		return errors.New("pending is required")
	}
	if p.State == "" {
		p.State = PendingStatePending
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.PendingPath(), raw, 0o644)
}

// RemovePending 删除 pending.json（替换失败、升级取消等场景）。
func (s *Store) RemovePending() error {
	err := os.Remove(s.PendingPath())
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// MarkRolledBack 把 pending 标记为已回滚（保留追溯信息）。
func (s *Store) MarkRolledBack(p *Pending) error {
	if p == nil {
		return errors.New("pending is required")
	}
	p.State = PendingStateRolledBack
	return s.SavePending(p)
}

// WriteSuccess 记录成功升级并清除 pending。
func (s *Store) WriteSuccess(p *Pending) error {
	if p == nil {
		return errors.New("pending is required")
	}
	raw, err := json.MarshalIndent(struct {
		FromVersion string `json:"from_version"`
		ToVersion   string `json:"to_version"`
		SHA256      string `json:"sha256"`
		ConfirmedAt int64  `json:"confirmed_at"`
	}{p.FromVersion, p.ToVersion, p.SHA256, time.Now().Unix()}, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(s.SuccessPath(), raw, 0o644); err != nil {
		return err
	}
	return s.RemovePending()
}

// Blocked 读回熔断集合。
func (s *Store) Blocked() (map[string]bool, error) {
	out := map[string]bool{}
	raw, err := os.ReadFile(s.BlockedPath())
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, err
	}
	var records []blockedRecord
	if err := json.Unmarshal(raw, &records); err != nil {
		return nil, fmt.Errorf("parse blocked.json: %w", err)
	}
	for _, rec := range records {
		out[BlockKey(rec.Version, rec.SHA256)] = true
	}
	return out, nil
}

// AddBlocked 把一个版本加入熔断列表（最多保留最近 20 条）。
func (s *Store) AddBlocked(version, sha256, reason string) error {
	records := []blockedRecord{}
	if raw, err := os.ReadFile(s.BlockedPath()); err == nil {
		_ = json.Unmarshal(raw, &records)
	} else if !os.IsNotExist(err) {
		return err
	}
	key := BlockKey(version, sha256)
	filtered := records[:0]
	for _, rec := range records {
		if BlockKey(rec.Version, rec.SHA256) != key {
			filtered = append(filtered, rec)
		}
	}
	records = append(filtered, blockedRecord{
		Version: version,
		SHA256:  sha256,
		Reason:  reason,
		Time:    time.Now().Unix(),
	})
	if len(records) > 20 {
		records = records[len(records)-20:]
	}
	raw, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.BlockedPath(), raw, 0o644)
}

// writeFileAtomic 先写 tmp 再 rename。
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

// BootstrapResult 是启动期自愈的结果。
type BootstrapResult struct {
	// RolledBack 为 true 表示本次启动触发了回滚，调用方应立即退出，
	// 让 supervisor 拉起旧版本。
	RolledBack bool
	// Reason 是判定原因，便于日志与排障。
	Reason string
	// Pending 是涉及的升级记录（可能为 nil）。
	Pending *Pending
}

// BootstrapConfig 是启动期自愈的配置。
type BootstrapConfig struct {
	// Dir 是自更新状态目录。
	Dir string
	// CurrentVersion 是当前运行的版本。
	CurrentVersion string
	// MaxBootAttempts 是判定崩溃循环的启动次数阈值；<=0 时取 2。
	MaxBootAttempts int
	// Swapper 负责回滚时替换二进制。
	Swapper *Swapper
	// SelfCheck 是启动自检；返回错误即判定升级不健康。
	// 回调会收到 pending 记录，便于核对目标版本。
	SelfCheck func(p *Pending) error
	// Journal 用于记录事件；可为 nil。
	Journal *Journal
}

// Bootstrap 执行启动期自愈。
//
// 三种情形：没有 pending → 正常启动；pending 已是 rolled_back → 正常启动；
// 否则启动计数加一，达到阈值（崩溃循环）或自检失败即自动回滚到上一版本。
func Bootstrap(cfg BootstrapConfig) (BootstrapResult, error) {
	store := &Store{Dir: cfg.Dir}
	p, err := store.LoadPending()
	if err != nil {
		return BootstrapResult{}, err
	}
	if p == nil {
		return BootstrapResult{Reason: "no_pending"}, nil
	}
	if p.State == PendingStateRolledBack {
		return BootstrapResult{Reason: "already_rolled_back", Pending: p}, nil
	}

	p.Attempts++
	maxAttempts := cfg.MaxBootAttempts
	if maxAttempts <= 0 {
		maxAttempts = 2
	}

	reason := ""
	if p.Attempts >= maxAttempts {
		reason = fmt.Sprintf("boot attempts %d reached limit %d: upgrade is crash-looping", p.Attempts, maxAttempts)
	} else if cfg.SelfCheck != nil {
		if err := cfg.SelfCheck(p); err != nil {
			reason = "startup self check failed: " + err.Error()
		}
	}
	if reason == "" {
		if err := store.WriteSuccess(p); err != nil {
			return BootstrapResult{}, err
		}
		if cfg.Journal != nil {
			_ = cfg.Journal.Append(Event{Event: EventSucceeded, FromVersion: p.FromVersion, ToVersion: p.ToVersion, SHA256: p.SHA256, Detail: "health confirmed"})
		}
		return BootstrapResult{Reason: "health_confirmed", Pending: p}, nil
	}

	if err := rollbackPending(store, cfg, p, reason); err != nil {
		return BootstrapResult{}, err
	}
	return BootstrapResult{RolledBack: true, Reason: reason, Pending: p}, nil
}

// rollbackPending 执行回滚：换回旧二进制 → 标记 rolled_back → 熔断该版本 → 记事件。
func rollbackPending(store *Store, cfg BootstrapConfig, p *Pending, reason string) error {
	if cfg.Swapper != nil {
		if err := cfg.Swapper.Rollback(); err != nil {
			return fmt.Errorf("rollback failed: %w", err)
		}
	}
	if err := store.MarkRolledBack(p); err != nil {
		return err
	}
	if err := store.AddBlocked(p.ToVersion, p.SHA256, reason); err != nil {
		return err
	}
	if cfg.Journal != nil {
		_ = cfg.Journal.Append(Event{Event: EventRolledBack, FromVersion: p.FromVersion, ToVersion: p.ToVersion, SHA256: p.SHA256, Detail: reason})
	}
	return nil
}
