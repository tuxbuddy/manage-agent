// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

// Package data —— 把大数据拉取协议的恢复状态持久化到 SQLite 中。
//
// ongoing_tasks 表每行记录一个进行中的大数据会话。Agent 启动时，
// LargeReporter.Resume() 会扫描该表，并以已存的 task_id 重发
// DATA_REQ_NEW 来逐条续传：后端可以选择从已写入的偏移处下发
// REQUIRE_FRAGMENT 继续中途接力，也可以强制 RESTART——届时 Agent
// 删除该行并以 task_id=0 重试一次。
//
// 并发：
//   - *sql.DB 句柄本身是并发安全的；多个 goroutine 可同时调用
//     OngoingStore 的方法。
//   - 打开数据库时启用了 WAL 日志模式，因此读取不会阻塞写入。
//
// 持久化：
//   - 每个方法各自提交单条语句（不使用显式事务）。这样做是可接受的，
//     因为每个逻辑操作本身就是一条 SQL 语句。
//   - 文件损坏时的恢复策略：调用方应把 New() 的失败视作启动期的致命
//     错误，由 supervisor 重新创建一个干净的数据库目录。
package data

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// OngoingTask 表示一个进行中的大数据会话。
//
// 调用 Upsert 时除 TaskID 外，所有字段都必填；TaskID 在尚未收到
// 服务端分配的会话 id 时可以为 0。当带有非零 task_id 的首个
// DATA_REQ_NEW_RESP 抵达后，再用 UpdateTaskID 把占位行替换掉。
type OngoingTask struct {
	TaskID     uint64
	DataID     uint64
	TotalSize  uint64
	MD5        string
	SourcePath string
	CreateTime int64 // Unix 时间戳（秒）
}

// OngoingStore 为 ongoing_tasks SQLite 表提供类型化的访问入口。
type OngoingStore struct {
	db *sql.DB
}

// ErrOngoingNotFound 在 GetByDataID 没有命中任何行时返回。
var ErrOngoingNotFound = errors.New("ongoing_store: not found")

// NewOngoingStore 在 dbPath 处打开（必要时创建）SQLite 数据库，
// 启用 WAL 模式并确保 ongoing_tasks 表与索引就绪。调用方在
// 关闭阶段必须对返回的 store 调用 Close。
func NewOngoingStore(dbPath string) (*OngoingStore, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	// _journal_mode=WAL 让多读单写并行执行，非常适合 agent 这种低并发
	// 工作负载（一个 reporter goroutine + 一个可选的恢复扫描）。
	// _busy_timeout=5000 让锁竞争时最多等待 5 秒再失败，而不是立刻报错。
	dsn := fmt.Sprintf("%s?_journal_mode=WAL&_busy_timeout=5000&_synchronous=NORMAL", dbPath)
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}
	if err := createOngoingSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &OngoingStore{db: db}, nil
}

// Close 释放底层数据库句柄。
func (s *OngoingStore) Close() error { return s.db.Close() }

// createOngoingSchema 幂等地创建表与配套索引。
// 在 NewOngoingStore 内部调用，使单元测试可以默认 schema 已就绪。
func createOngoingSchema(db *sql.DB) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS ongoing_tasks (
    task_id     INTEGER PRIMARY KEY,
    data_id     INTEGER NOT NULL,
    total_size  INTEGER NOT NULL,
    md5         TEXT NOT NULL,
    source_path TEXT NOT NULL,
    create_time INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ongoing_data_id ON ongoing_tasks(data_id);
`
	if _, err := db.Exec(ddl); err != nil {
		return fmt.Errorf("create ongoing schema: %w", err)
	}
	return nil
}

// Upsert 以 task_id 为主键插入或替换一行。
//
// 注意：因为 task_id 是主键，全新会话在 Upsert 时应当带一个唯一的
// 占位符（例如当前的 unix 微秒），等服务端通过 DATA_REQ_NEW_RESP
// 分配真实 task_id 后，再用 UpdateTaskID 把主键替换过来。
// Upsert 故意采用 REPLACE 语义，使崩溃后的恢复保持幂等。
func (s *OngoingStore) Upsert(task OngoingTask) error {
	if task.CreateTime == 0 {
		task.CreateTime = time.Now().Unix()
	}
	const q = `INSERT OR REPLACE INTO ongoing_tasks
        (task_id, data_id, total_size, md5, source_path, create_time)
        VALUES (?, ?, ?, ?, ?, ?)`
	if _, err := s.db.Exec(q, task.TaskID, task.DataID, task.TotalSize, task.MD5, task.SourcePath, task.CreateTime); err != nil {
		return fmt.Errorf("upsert ongoing_tasks: %w", err)
	}
	return nil
}

// UpdateTaskID 把占位行的 task_id 改为服务端分配的真实值。
// 若 newID 对应的行已经存在（极小概率的竞态），保留已有的那一行
// 并删除旧的占位行。
func (s *OngoingStore) UpdateTaskID(oldID, newID uint64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// 若 newID 对应的行已存在（来自前一次尝试遗留的重复 RESUME），
	// 删除占位符，保留这条规范记录。
	var existing int
	if err := tx.QueryRow(`SELECT COUNT(1) FROM ongoing_tasks WHERE task_id = ?`, newID).Scan(&existing); err != nil {
		return fmt.Errorf("check new id: %w", err)
	}
	if existing > 0 {
		if _, err := tx.Exec(`DELETE FROM ongoing_tasks WHERE task_id = ?`, oldID); err != nil {
			return fmt.Errorf("delete placeholder: %w", err)
		}
	} else {
		if _, err := tx.Exec(`UPDATE ongoing_tasks SET task_id = ? WHERE task_id = ?`, newID, oldID); err != nil {
			return fmt.Errorf("update task_id: %w", err)
		}
	}
	return tx.Commit()
}

// Delete 按 task_id 删除一行；行不存在时是 no-op。
func (s *OngoingStore) Delete(taskID uint64) error {
	if _, err := s.db.Exec(`DELETE FROM ongoing_tasks WHERE task_id = ?`, taskID); err != nil {
		return fmt.Errorf("delete ongoing_task: %w", err)
	}
	return nil
}

// GetByDataID 返回 data_id 对应的进行中行（若存在）。命中时第二个返回值为 true。
// 典型用途：在新发起 Report(dataID, ...) 之前判断是否可复用既有 task_id 续传。
func (s *OngoingStore) GetByDataID(dataID uint64) (*OngoingTask, bool, error) {
	const q = `SELECT task_id, data_id, total_size, md5, source_path, create_time
               FROM ongoing_tasks WHERE data_id = ? LIMIT 1`
	row := s.db.QueryRow(q, dataID)
	var t OngoingTask
	if err := row.Scan(&t.TaskID, &t.DataID, &t.TotalSize, &t.MD5, &t.SourcePath, &t.CreateTime); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("get by data_id: %w", err)
	}
	return &t, true, nil
}

// All 返回所有行——在启动时由 LargeReporter.Resume 使用。
//
// 行按 create_time 升序返回，因此较旧的会话会被优先重试；如需其它
// 顺序，调用方需自行对返回切片排序。
func (s *OngoingStore) All() ([]OngoingTask, error) {
	const q = `SELECT task_id, data_id, total_size, md5, source_path, create_time
               FROM ongoing_tasks ORDER BY create_time ASC`
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, fmt.Errorf("list ongoing_tasks: %w", err)
	}
	defer rows.Close()

	var out []OngoingTask
	for rows.Next() {
		var t OngoingTask
		if err := rows.Scan(&t.TaskID, &t.DataID, &t.TotalSize, &t.MD5, &t.SourcePath, &t.CreateTime); err != nil {
			return nil, fmt.Errorf("scan row: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows iter: %w", err)
	}
	return out, nil
}
