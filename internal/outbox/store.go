// Package outbox 实现命令/运维执行结果的本地持久化 Outbox（issue #3）。
//
// 可靠性缺口：结果回传三次重试全失败后，旧实现把结果丢在内存里，
// 进程退出即丢失，控制面只能按超时判定 → 人工/AI 重试 → 重复变更。
//
// Outbox 语义：
//   - 先落盘再回传：结果先写进 SQLite（WAL 模式），无论回传成败都在；
//   - acked：回传成功（HTTP 2xx 即控制面确认收到）后标记，保留一段时间
//     供观测，随后按保留期清理；
//   - 补发：进程重启 / 断线恢复后，Dispatcher 周期性重发 pending 条目，
//     指数退避 + 上限，超过最大尝试次数标记 exhausted 并告警；
//   - 幂等去重：唯一键 = (task_id, attempt, fencing_token)。同一结果
//     重试重发不会产生第二行；控制面重派同一任务且节点已有一个
//     pending 结果时，worker 不再重复执行（防重复副作用），只把存量
//     结果提前补发。控制面侧按同样三元组去重属于 manage-service 的
//     配套改造，不在本仓库范围内；
//   - 容量上限：总数超过 max_entries 先淘汰最旧的 acked；pending 超过
//     pending_cap 淘汰最旧的并打告警日志（丢数据换磁盘安全）。
//
// 并发：*sql.DB 并发安全；Enqueue 用进程内互斥锁串行化「计算 attempt +
// 插入」，避免同任务并发入队产生重复 attempt。
package outbox

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oekit/logx"

	_ "github.com/mattn/go-sqlite3"
)

// 条目状态与类别（稳定枚举，落盘值，不得随意改名）。
const (
	StatusPending   = "pending"
	StatusAcked     = "acked"
	StatusExhausted = "exhausted"

	KindCommand = "command" // HTTP 命令任务结果（action_id）
	KindOps     = "ops"     // HTTP 运维任务结果（target_id）
)

// Limits 控制 Outbox 的容量与重试边界。零值字段走 DefaultLimits 兜底。
type Limits struct {
	// MaxEntries 条目总数上限（含 pending/acked/exhausted）。超出时先淘汰
	// 最旧的 acked；仍超出则拒绝新写入（不静默丢 pending 结果）。
	MaxEntries int
	// PendingCap 未投递条目上限。超出时淘汰最旧的 pending 并告警——
	// 这是唯一会丢执行结果的路径，必须留日志。
	PendingCap int
	// RetainAckedSec 已投递条目的保留秒数（观测窗口），过期清理。0 = 默认。
	RetainAckedSec int
	// DirectSendSec 新条目的「直接回传窗口」秒数：入队后先把 next_retry_at
	// 推到这么远，worker 在窗口内自己做 3 次快速重试，Dispatcher 不会抢发，
	// 窗口过后仍未 acked 才由 Dispatcher 接管慢速补发。0 = 默认。
	DirectSendSec int
	// MaxSendAttempts 单条 pending 的补发尝试上限，超过标记 exhausted。
	// 0 = 默认；负数 = 不设限。
	MaxSendAttempts int
}

// DefaultLimits 返回生产默认值。
func DefaultLimits() Limits {
	return Limits{
		MaxEntries:      10000,
		PendingCap:      2000,
		RetainAckedSec:  3600,
		DirectSendSec:   90,
		MaxSendAttempts: 20,
	}
}

// withDefaults 补齐零值字段。
func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxEntries <= 0 {
		l.MaxEntries = d.MaxEntries
	}
	if l.PendingCap <= 0 {
		l.PendingCap = d.PendingCap
	}
	if l.RetainAckedSec <= 0 {
		l.RetainAckedSec = d.RetainAckedSec
	}
	if l.DirectSendSec <= 0 {
		l.DirectSendSec = d.DirectSendSec
	}
	if l.MaxSendAttempts == 0 {
		l.MaxSendAttempts = d.MaxSendAttempts
	}
	return l
}

// Entry 是 Outbox 的一行。
type Entry struct {
	ID           int64
	Kind         string
	TaskID       string // 控制面任务标识（action_id / target_id 的十进制串）
	Attempt      int64  // 同一 task_id 的第几次执行结果（节点侧合成，见 Enqueue）
	FencingToken string // 控制面 fencing token；当前协议未下发，恒为空串
	RefID        uint64 // 回传 URL 中的数字 id（action_id / target_id）
	AgentID      uint64 // 入队时的 agent id（仅观测；回传始终用当前 id）
	Status       string
	Attempts     int
	Payload      []byte // 回传载荷 JSON（CommandReport / OpsReport 的序列化）
	NextRetryAt  int64  // unix 秒
	CreatedAt    int64
	UpdatedAt    int64
}

// Key 是幂等去重键：kind + (task_id, attempt, fencing_token)。
// kind 必须进入键——命令任务（action_id）与运维任务（target_id）的
// task_id 都是十进制数字串，同一数值（如 "1"）在不同 kind 下是不同结果，
// 不含 kind 会让第二条被唯一索引拒绝或错误去重。
type Key struct {
	Kind         string
	TaskID       string
	Attempt      int64
	FencingToken string
}

// DedupKey 序列化为唯一键字符串。
func (k Key) DedupKey() string {
	return k.Kind + "|" + k.TaskID + "|" + fmt.Sprint(k.Attempt) + "|" + k.FencingToken
}

// Store 是 SQLite 持久化的 Outbox。
type Store struct {
	mu     sync.Mutex // 串行化 Enqueue 的 attempt 计算与插入
	db     *sql.DB
	limits Limits
	log    logx.Logger
}

// ErrFull 表示条目总数超限且无可淘汰的 acked 条目，新结果被拒绝。
var ErrFull = errors.New("outbox: entry limit reached")

// Open 打开（必要时创建）Outbox 数据库。文件损坏等打开失败由调用方
// 决定降级策略（生产路径降级为不落盘直接回传，并打错误日志）。
func Open(path string, limits Limits, log logx.Logger) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("outbox: db path is required")
	}
	if log == nil {
		log = logx.Nop()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create outbox dir: %w", err)
	}
	// 与 internal/data.OngoingStore 一致：WAL + busy_timeout，读不阻塞写。
	dsn := fmt.Sprintf("%s?_journal_mode=WAL&_busy_timeout=5000&_synchronous=NORMAL", path)
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("open outbox db: %w", err)
	}
	if err := createSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, limits: limits.withDefaults(), log: log}, nil
}

func createSchema(db *sql.DB) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS outbox_entries (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_key     TEXT NOT NULL,
    kind          TEXT NOT NULL,
    task_id       TEXT NOT NULL,
    attempt       INTEGER NOT NULL DEFAULT 1,
    fencing_token TEXT NOT NULL DEFAULT '',
    ref_id        INTEGER NOT NULL DEFAULT 0,
    agent_id      INTEGER NOT NULL DEFAULT 0,
    status        TEXT NOT NULL DEFAULT 'pending',
    attempts      INTEGER NOT NULL DEFAULT 0,
    payload       BLOB NOT NULL,
    next_retry_at INTEGER NOT NULL,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_outbox_dedup ON outbox_entries(dedup_key);
CREATE INDEX IF NOT EXISTS idx_outbox_due ON outbox_entries(status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_outbox_task ON outbox_entries(kind, task_id, status);
`
	if _, err := db.Exec(ddl); err != nil {
		return fmt.Errorf("create outbox schema: %w", err)
	}
	return nil
}

// Close 释放数据库句柄。
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Enqueue 持久化一条结果。命中 (task_id, attempt, fencing_token) 唯一键时
// 不产生新行（first payload wins），返回已有条目且 enqueued=false —— 这是
// 「重试重发不双发」的节点侧保证。
//
// Attempt 语义：调用方不知道控制面的 attempt 号（当前协议未下发），这里
// 取「同 task_id 已有条目数 + 1」：首次执行 → attempt=1；控制面重派且
// worker 再次执行后 → attempt=2 的新行，两个结果都会被补发，由控制面按
// 三元组去重（配套改造，见包注释）。
//
// 入队即触发容量治理（清 acked、淘汰超额 pending）。
func (s *Store) Enqueue(kind, taskID string, refID, agentID uint64,
	attempt int64, fencingToken string, payload []byte,
) (Entry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()

	if attempt <= 0 {
		var n int
		if err := s.db.QueryRow(
			`SELECT COUNT(1) FROM outbox_entries WHERE kind = ? AND task_id = ?`,
			kind, taskID).Scan(&n); err != nil {
			return Entry{}, false, fmt.Errorf("count attempts: %w", err)
		}
		attempt = int64(n) + 1
	}
	key := Key{Kind: kind, TaskID: taskID, Attempt: attempt, FencingToken: fencingToken}
	// 先按业务键（kind + task_id + attempt + fencing）查存量：兼容升级前
	// 写入的旧 dedup_key（不含 kind）行，也避免重复入队。
	if existing, getErr := s.getByKey(kind, taskID, attempt, fencingToken); getErr == nil && existing != nil {
		return *existing, false, nil
	}

	res, err := s.db.Exec(
		`INSERT INTO outbox_entries
         (dedup_key, kind, task_id, attempt, fencing_token, ref_id, agent_id,
          status, attempts, payload, next_retry_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`,
		key.DedupKey(), kind, taskID, attempt, fencingToken, refID, agentID,
		StatusPending, payload, now+int64(s.limits.DirectSendSec), now, now)
	if err == nil {
		id, _ := res.LastInsertId()
		e, getErr := s.getByID(id)
		if getErr != nil {
			return Entry{}, false, getErr
		}
		if _, _, limitErr := s.enforceLimitsLocked(now); errors.Is(limitErr, ErrFull) {
			// 治理后仍超限且无 acked 可淘汰：回滚这条新结果并拒绝，
			// 调用方降级为直传。不静默丢已保存的旧结果。
			_, _ = s.db.Exec(`DELETE FROM outbox_entries WHERE id = ?`, id)
			return Entry{}, false, ErrFull
		}
		return *e, true, nil
	}
	// 唯一键冲突 → 已有同 (task_id, attempt, fencing) 条目，first wins。
	if isUniqueViolation(err) {
		existing, getErr := s.getByKey(kind, taskID, attempt, fencingToken)
		if getErr != nil {
			return Entry{}, false, getErr
		}
		if existing != nil {
			return *existing, false, nil
		}
	}
	return Entry{}, false, fmt.Errorf("insert outbox entry: %w", err)
}

// FindPending 返回指定任务当前 pending 的条目（若存在）。worker 用它实现
// 「已有未投递结果时不重复执行」。
func (s *Store) FindPending(kind, taskID string) (Entry, bool, error) {
	const q = `SELECT ` + entryCols + ` FROM outbox_entries
               WHERE kind = ? AND task_id = ? AND status = ?
               ORDER BY id DESC LIMIT 1`
	e, err := s.queryEntry(q, kind, taskID, StatusPending)
	if err != nil {
		return Entry{}, false, err
	}
	return e.Entry, e.found, nil
}

// RequeueNow 把一条 pending 的补发时间提前到当前时刻（worker 发现存量
// 未投递结果时调用，让本轮 Dispatcher 立刻补发而不是等满退避窗口）。
func (s *Store) RequeueNow(id int64) error {
	now := time.Now().Unix()
	res, err := s.db.Exec(
		`UPDATE outbox_entries SET next_retry_at = ?, updated_at = ?
         WHERE id = ? AND status = ?`, now, now, id, StatusPending)
	if err != nil {
		return fmt.Errorf("requeue outbox entry: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("outbox: entry %d not pending", id)
	}
	return nil
}

// DuePending 列出到期应补发的 pending 条目（按入队顺序，最旧优先）。
func (s *Store) DuePending(now int64, limit int) ([]Entry, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(
		`SELECT `+entryCols+` FROM outbox_entries
         WHERE status = ? AND next_retry_at <= ?
         ORDER BY id ASC LIMIT ?`, StatusPending, now, limit)
	if err != nil {
		return nil, fmt.Errorf("query due outbox: %w", err)
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		if err := scanEntry(rows, &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// MarkAcked 标记条目已投递（控制面确认收到）。保留一行供观测，
// 由 EnforceLimits 按保留期清理。
func (s *Store) MarkAcked(id int64) error {
	now := time.Now().Unix()
	res, err := s.db.Exec(
		`UPDATE outbox_entries SET status = ?, updated_at = ? WHERE id = ?`,
		StatusAcked, now, id)
	if err != nil {
		return fmt.Errorf("ack outbox entry: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("outbox: entry %d not found", id)
	}
	return nil
}

// MarkFailed 记一次补发失败：attempts+1，按 nextRetryAt 排期下一次；
// 尝试次数达到 MaxSendAttempts 时标记 exhausted（不再补发，保留一行
// 供排障，打告警日志）。
func (s *Store) MarkFailed(id int64, nextRetryAt time.Time) error {
	now := time.Now().Unix()
	attempts := 0
	if err := s.db.QueryRow(
		`SELECT attempts FROM outbox_entries WHERE id = ?`, id).Scan(&attempts); err != nil {
		return fmt.Errorf("load outbox attempts: %w", err)
	}
	attempts++
	status := StatusPending
	if s.limits.MaxSendAttempts > 0 && attempts >= s.limits.MaxSendAttempts {
		status = StatusExhausted
		s.log.Warn("outbox entry exhausted; result will not be re-delivered",
			"id", id, "attempts", attempts)
	}
	_, err := s.db.Exec(
		`UPDATE outbox_entries SET status = ?, attempts = ?, next_retry_at = ?, updated_at = ?
         WHERE id = ?`,
		status, attempts, nextRetryAt.Unix(), now, id)
	if err != nil {
		return fmt.Errorf("mark outbox failure: %w", err)
	}
	return nil
}

// Stats 是容量/健康度快照（日志与测试用）。
type Stats struct {
	Pending   int
	Acked     int
	Exhausted int
}

// Stats 返回各状态条目数。
func (s *Store) Stats() (Stats, error) {
	var st Stats
	rows, err := s.db.Query(`SELECT status, COUNT(1) FROM outbox_entries GROUP BY status`)
	if err != nil {
		return st, fmt.Errorf("outbox stats: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			return st, err
		}
		switch status {
		case StatusPending:
			st.Pending = n
		case StatusAcked:
			st.Acked = n
		case StatusExhausted:
			st.Exhausted = n
		}
	}
	return st, rows.Err()
}

// EnforceLimits 容量治理：
//  1. 清理超过保留期的 acked；
//  2. 总数超限时淘汰最旧的 acked；
//  3. pending 超过 PendingCap 时淘汰最旧的 pending 并告警。
//
// 返回各类清理数量，便于测试断言与周期日志。
func (s *Store) EnforceLimits(now int64) (evictedAcked, droppedPending int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enforceLimitsLocked(now)
}

func (s *Store) enforceLimitsLocked(now int64) (evictedAcked, droppedPending int, err error) {
	// 1. 保留期外的 acked 直接清理。
	retain := int64(s.limits.RetainAckedSec)
	res, err := s.db.Exec(
		`DELETE FROM outbox_entries WHERE status = ? AND updated_at <= ?`,
		StatusAcked, now-retain)
	if err != nil {
		return 0, 0, fmt.Errorf("purge acked: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		evictedAcked = int(n)
	}

	// 2. 总数超限：先淘汰最旧的 acked。
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM outbox_entries`).Scan(&total); err != nil {
		return evictedAcked, 0, fmt.Errorf("count entries: %w", err)
	}
	if excess := total - s.limits.MaxEntries; excess > 0 {
		res, err := s.db.Exec(
			`DELETE FROM outbox_entries WHERE id IN (
               SELECT id FROM outbox_entries WHERE status = ?
               ORDER BY id ASC LIMIT ?)`, StatusAcked, excess)
		if err != nil {
			return evictedAcked, 0, fmt.Errorf("evict acked: %w", err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			evictedAcked += int(n)
			total -= int(n)
		}
		// 仍超限且全是未投递结果：拒绝而不是悄悄丢（ErrFull 由调用方
		// 降级处理），等待 acked 老化或人工介入。
		if total > s.limits.MaxEntries {
			return evictedAcked, 0, ErrFull
		}
	}

	// 3. pending 超限：淘汰最旧的并告警（唯一丢执行结果的路径）。
	var pending int
	if err := s.db.QueryRow(
		`SELECT COUNT(1) FROM outbox_entries WHERE status = ?`,
		StatusPending).Scan(&pending); err != nil {
		return evictedAcked, 0, fmt.Errorf("count pending: %w", err)
	}
	if excess := pending - s.limits.PendingCap; excess > 0 {
		res, err := s.db.Exec(
			`DELETE FROM outbox_entries WHERE id IN (
               SELECT id FROM outbox_entries WHERE status = ?
               ORDER BY id ASC LIMIT ?)`, StatusPending, excess)
		if err != nil {
			return evictedAcked, droppedPending, fmt.Errorf("drop pending: %w", err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			droppedPending = int(n)
			s.log.Warn("outbox pending cap exceeded; dropping oldest unreported results",
				"dropped", droppedPending, "pending_cap", s.limits.PendingCap)
		}
	}
	return evictedAcked, droppedPending, nil
}

// ---------------------------------------------------------------------------
// 内部查询辅助
// ---------------------------------------------------------------------------

const entryCols = `id, kind, task_id, attempt, fencing_token, ref_id, agent_id,
                   status, attempts, payload, next_retry_at, created_at, updated_at`

type rowScanner interface{ Scan(dest ...any) error }

func scanEntry(rows rowScanner, e *Entry) error {
	if err := rows.Scan(&e.ID, &e.Kind, &e.TaskID, &e.Attempt, &e.FencingToken,
		&e.RefID, &e.AgentID, &e.Status, &e.Attempts, &e.Payload,
		&e.NextRetryAt, &e.CreatedAt, &e.UpdatedAt); err != nil {
		return fmt.Errorf("scan outbox row: %w", err)
	}
	return nil
}

func (s *Store) getByID(id int64) (*Entry, error) {
	q := `SELECT ` + entryCols + ` FROM outbox_entries WHERE id = ?`
	e, err := s.queryEntry(q, id)
	if err != nil {
		return nil, err
	}
	if !e.found {
		return nil, fmt.Errorf("outbox: entry %d vanished after insert", id)
	}
	return &e.Entry, nil
}

func (s *Store) getByKey(kind, taskID string, attempt int64, fencingToken string) (*Entry, error) {
	q := `SELECT ` + entryCols + ` FROM outbox_entries
          WHERE kind = ? AND task_id = ? AND attempt = ? AND fencing_token = ?`
	e, err := s.queryEntry(q, kind, taskID, attempt, fencingToken)
	if err != nil {
		return nil, err
	}
	if !e.found {
		return nil, nil
	}
	return &e.Entry, nil
}

// queryEntry 执行单行查询；found=false 表示无行（不是错误）。
func (s *Store) queryEntry(q string, args ...any) (struct {
	Entry
	found bool
}, error,
) {
	row := s.db.QueryRow(q, args...)
	var e struct {
		Entry
		found bool
	}
	switch err := scanEntry(row, &e.Entry); {
	case err == nil:
		e.found = true
	case errors.Is(err, sql.ErrNoRows):
	default:
		return e, fmt.Errorf("query outbox entry: %w", err)
	}
	return e, nil
}

// isUniqueViolation 判断是否 SQLite 唯一键/主键冲突（UNIQUE constraint failed）。
func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}
