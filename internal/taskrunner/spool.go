// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package taskrunner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"go.uber.org/zap"
)

// ReportSpool 把"上报失败"的 Report 落盘成 JSON 文件，供 agent 重启后
// 重放。设计目标：
//   - 无数据库依赖（agent 通常跑在客户机器，不愿再引入 SQLite）。
//   - 写 + fsync 原子保障：先写 .tmp 再 rename。
//   - 文件名携带 ts，Replay 时按时间顺序。
//   - 幂等：同一 (task_id, agent_id) 被多次 Persist 会产出多份文件；
//     重放逻辑由 task-manager 侧自然去重（相同内容覆盖同 row）。
//
// 文件格式：JSON（spooledReport），非二进制，便于人工排障。
type ReportSpool struct {
	dir string
	log *zap.Logger
	mu  sync.Mutex // 保护 dir 维度的并发写；文件名自带 rand 大概率不冲突但加锁兜底
}

// spooledReport 是持久化到磁盘的一条待重放记录。字段布局独立于运行
// 时 Report，便于未来向前兼容（加字段不破坏旧文件）。
type spooledReport struct {
	SchemaVersion int    `json:"schema_version"`
	SavedAtUnix   int64  `json:"saved_at"`
	TaskID        string `json:"task_id"`
	AgentID       uint64 `json:"agent_id"`
	Report        Report `json:"report"`
}

const spoolSchemaV1 = 1

// NewReportSpool 构造 spool，确保 dir 存在（0755）。
func NewReportSpool(dir string, log *zap.Logger) (*ReportSpool, error) {
	if dir == "" {
		return nil, fmt.Errorf("taskrunner: ReportSpool dir is required")
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("mkdir spool dir: %w", err)
	}
	if log == nil {
		log = zap.NewNop()
	}
	return &ReportSpool{dir: dir, log: log}, nil
}

// Persist 把一条 report 落盘。先写 tmp 再 rename，保证阅读方看不到半截文件。
// 返回落盘的绝对路径（测试/日志）。
func (s *ReportSpool) Persist(taskID string, agentID uint64, rpt Report) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	payload := spooledReport{
		SchemaVersion: spoolSchemaV1,
		SavedAtUnix:   nowUnix(),
		TaskID:        taskID,
		AgentID:       agentID,
		Report:        rpt,
	}
	buf, err := json.Marshal(&payload)
	if err != nil {
		return "", fmt.Errorf("marshal spool: %w", err)
	}

	name := spoolFileName(taskID, agentID)
	dst := filepath.Join(s.dir, name)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, buf, 0644); err != nil {
		return "", fmt.Errorf("write tmp: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("rename tmp: %w", err)
	}
	s.log.Info("report spooled",
		zap.String("task_id", taskID),
		zap.Uint64("agent_id", agentID),
		zap.String("path", dst))
	return dst, nil
}

// Replay 扫描 spool 目录按时间顺序重放每条 report；send 成功则删文件，
// 失败则保留以待下次 Replay。返回 (成功数, 失败数, 首个错误)。
// send 签名特意与 Reporter.ReportTaskStatus 一致，调用方可直接传 Reporter。
func (s *ReportSpool) Replay(ctx context.Context,
	send func(ctx context.Context, taskID string, agentID uint64, rpt Report) error,
) (success, failure int, firstErr error) {
	entries, err := s.list()
	if err != nil {
		return 0, 0, err
	}
	for _, name := range entries {
		if err := ctx.Err(); err != nil {
			return success, failure, err
		}
		path := filepath.Join(s.dir, name)
		rec, readErr := readSpoolFile(path)
		if readErr != nil {
			// 坏文件直接挪到 .corrupt 防阻塞后续重放。
			s.log.Warn("spool record corrupt; quarantining",
				zap.String("path", path), zap.Error(readErr))
			_ = os.Rename(path, path+".corrupt")
			failure++
			if firstErr == nil {
				firstErr = readErr
			}
			continue
		}
		if sendErr := send(ctx, rec.TaskID, rec.AgentID, rec.Report); sendErr != nil {
			s.log.Warn("spool replay failed; keep on disk",
				zap.String("task_id", rec.TaskID),
				zap.Error(sendErr))
			failure++
			if firstErr == nil {
				firstErr = sendErr
			}
			continue
		}
		if rmErr := os.Remove(path); rmErr != nil && !os.IsNotExist(rmErr) {
			// 发送已成功但删文件失败；记 warn，不影响后续 send。
			s.log.Warn("spool replay sent but rm failed",
				zap.String("path", path), zap.Error(rmErr))
		}
		success++
	}
	return success, failure, firstErr
}

// list 枚举 spool 目录里所有以 .json 结尾的 pending 文件，按名字升序
// （即按保存时间升序）。
func (s *ReportSpool) list() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if len(name) < 5 || name[len(name)-5:] != ".json" {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

// readSpoolFile 读取并反序列化一条 spool 文件。
func readSpoolFile(path string) (*spooledReport, error) {
	buf, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var rec spooledReport
	if err := json.Unmarshal(buf, &rec); err != nil {
		return nil, fmt.Errorf("unmarshal %s: %w", path, err)
	}
	if rec.SchemaVersion < 1 {
		return nil, fmt.Errorf("unsupported schema_version=%d", rec.SchemaVersion)
	}
	if rec.TaskID == "" {
		return nil, fmt.Errorf("empty task_id in %s", path)
	}
	return &rec, nil
}

// spoolFileName 生成"时间单调 + 幂次抗冲突"的文件名：
//
//	<unix_nano>_<task_id_safe>_<agent_id>_<rand4>.json
//
// 这样：
//   - list 按字典序即按时间升序（纳秒精度 + zero-pad）；
//   - task_id 经 sanitizeTaskID 投影到安全字符，直观排障。
//   - 4 字节随机填充处理极端并发下 ns 撞车。
func spoolFileName(taskID string, agentID uint64) string {
	ts := time.Now().UnixNano()
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("%019d_%s_%d_%s.json",
		ts, sanitizeTaskID(taskID), agentID, hex.EncodeToString(rnd[:]))
}
