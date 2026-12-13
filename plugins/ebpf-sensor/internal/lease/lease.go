// Package lease 实现宿主侧本地探针租约（/run/system-monitor-probe/probe.lease，
// manage-agent#20 / system-monitor docs/probe-ownership.md）。
//
// 跨仓契约（system-monitor 侧只读）：
//   - 租约文件为 JSON 对象，字段：owner（如 "manage-agent/ebpf-sensor"）、
//     pid（持有者进程）、probes（持有的探针名列表）、budget_bytes、
//     acquired_at / expires_at（RFC3339 UTC）；
//   - 读取方校验 expires_at 与持有者 PID 存活状态：过期或持有者已死即视为
//     失效（可被回收），持有者崩溃不会死锁；
//   - system-monitor 读到租约被占用时返回 quality=unsupported + 占用者说明；
//   - 写入方（本仓 ebpf-sensor）在挂载常驻探针前 Acquire、卸载/退出时
//     Release，运行期间按 TTL/3 周期 Renew。
//
// 写入采用「同目录临时文件 + rename」原子替换；同进程内互斥由锁保证，
// 跨进程并发 Acquire 以 rename 后写者为准（文件租约语义，读取方以最终
// 内容+存活校验为准，不承诺跨进程强一致）。
package lease

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// DefaultPath 是租约文件约定路径（probe-ownership.md）。
const DefaultPath = "/run/system-monitor-probe/probe.lease"

// OwnerSensor 是本仓 ebpf-sensor 的租约持有者标识。
const OwnerSensor = "manage-agent/ebpf-sensor"

// DefaultTTL 是常驻探针租约的默认有效期；运行期间按 TTL/3 续约。
const DefaultTTL = 5 * time.Minute

// Lease 是租约文件的用户态形态（跨仓 JSON 契约）。
type Lease struct {
	Owner       string   `json:"owner"`
	PID         int      `json:"pid"`
	Probes      []string `json:"probes"`
	BudgetBytes int64    `json:"budget_bytes"`
	AcquiredAt  string   `json:"acquired_at"`
	ExpiresAt   string   `json:"expires_at"`
}

// HeldError 表示租约被其他存活持有者占用。
type HeldError struct {
	Lease Lease
}

func (e *HeldError) Error() string {
	return fmt.Sprintf("probe lease held by %s (pid %d) until %s; probes=%v",
		e.Lease.Owner, e.Lease.PID, e.Lease.ExpiresAt, e.Lease.Probes)
}

// Manager 管理租约文件（路径、时钟、存活判定均可注入以便单测）。
type Manager struct {
	path string
	now  func() time.Time
	// alive 判定持有者进程是否存活（默认 kill(pid,0) 语义）。
	alive func(pid int) bool

	mu sync.Mutex
}

// New 构造使用默认路径与真实时钟的 Manager；path 为空取 DefaultPath。
func New(path string) *Manager {
	return &Manager{path: path, now: time.Now, alive: processAlive}
}

// NewForTest 构造注入时钟与存活判定的 Manager（单测）。
func NewForTest(path string, now func() time.Time, alive func(pid int) bool) *Manager {
	if now == nil {
		now = time.Now
	}
	if alive == nil {
		alive = processAlive
	}
	return &Manager{path: path, now: now, alive: alive}
}

// Path 返回租约文件路径。
func (m *Manager) Path() string {
	if m.path == "" {
		return DefaultPath
	}
	return m.path
}

// State 是当前租约状态快照。
type State struct {
	Held     bool   // 被有效持有（未过期且持有者存活）
	Occupied bool   // 文件存在但按存活/过期规则已失效（可回收）
	Missing  bool   // 无租约文件
	Stale    bool   // JSON 损坏
	Lease    Lease  // 文件内容（存在时）
	Reason   string // 状态说明（结构化输出用）
}

// Inspect 读取并判定当前租约状态（不修改文件）。
func (m *Manager) Inspect() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inspectLocked()
}

func (m *Manager) inspectLocked() State {
	b, err := os.ReadFile(m.Path())
	if err != nil {
		if os.IsNotExist(err) {
			return State{Missing: true, Reason: "lease file absent"}
		}
		return State{Stale: true, Reason: "lease file unreadable: " + err.Error()}
	}
	var l Lease
	if err := json.Unmarshal(b, &l); err != nil {
		return State{Occupied: true, Stale: true, Reason: "lease file corrupted: " + err.Error()}
	}
	exp, err := time.Parse(time.RFC3339, l.ExpiresAt)
	if err != nil || l.Owner == "" || l.PID <= 0 {
		return State{Occupied: true, Stale: true, Lease: l, Reason: "lease fields invalid (owner/pid/expires_at)"}
	}
	if m.now().After(exp) {
		return State{Occupied: true, Lease: l, Reason: "lease expired at " + l.ExpiresAt}
	}
	if !m.alive(l.PID) {
		return State{Occupied: true, Lease: l, Reason: fmt.Sprintf("holder pid %d not alive", l.PID)}
	}
	return State{Held: true, Lease: l, Reason: "held by " + l.Owner}
}

// Acquire 获取租约。已有租约被有效持有时返回 *HeldError（结构化占用者
// 说明，供上层输出 quality=unsupported 语义）；失效（过期/持有者死亡/
// 损坏）则回收重写。
func (m *Manager) Acquire(owner string, pid int, probes []string, ttl time.Duration, budgetBytes int64) (*Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	st := m.inspectLocked()
	if st.Held && st.Lease.Owner != owner {
		return nil, &HeldError{Lease: st.Lease}
	}
	// 同 owner 重复 Acquire：视为续写（幂等，重启动场景覆盖自身残留）。
	return m.writeLocked(owner, pid, probes, ttl, budgetBytes)
}

// Renew 续约：仅持有者本人（owner+pid 与现有租约一致，含已过期但未易主
// 的租约）；无租约、损坏或他人持有（含同 owner 异 pid 的冒名）返回错误。
func (m *Manager) Renew(owner string, pid int, ttl time.Duration) (*Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	st := m.inspectLocked()
	if st.Missing {
		return nil, errors.New("no lease to renew")
	}
	if st.Stale {
		return nil, errors.New("lease file corrupted; renew refused")
	}
	if st.Lease.Owner != owner || st.Lease.PID != pid {
		return nil, &HeldError{Lease: st.Lease}
	}
	if !m.alive(pid) {
		return nil, fmt.Errorf("holder pid %d not alive; renew refused", pid)
	}
	return m.writeLocked(owner, pid, st.Lease.Probes, ttl, st.Lease.BudgetBytes)
}

// Release 释放租约：仅当文件内容与 owner（及 pid）匹配时删除；
// 无租约/他人持有为幂等 no-op。
func (m *Manager) Release(owner string, pid int) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	st := m.inspectLocked()
	if !st.Held && !st.Occupied {
		return nil // 无租约：幂等
	}
	if st.Lease.Owner != owner || (pid > 0 && st.Lease.PID != pid) {
		return nil // 他人持有：不动
	}
	err := os.Remove(m.Path())
	if err != nil && os.IsNotExist(err) {
		return nil
	}
	return err
}

// writeLocked 原子写入租约（同目录临时文件 + rename）。
func (m *Manager) writeLocked(owner string, pid int, probes []string, ttl time.Duration, budgetBytes int64) (*Lease, error) {
	now := m.now()
	l := Lease{
		Owner:       owner,
		PID:         pid,
		Probes:      probes,
		BudgetBytes: budgetBytes,
		AcquiredAt:  now.UTC().Format(time.RFC3339),
		ExpiresAt:   now.Add(ttl).UTC().Format(time.RFC3339),
	}
	if l.Probes == nil {
		l.Probes = []string{}
	}
	buf, err := json.Marshal(&l)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(m.Path())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("lease dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".probe.lease-*")
	if err != nil {
		return nil, fmt.Errorf("lease tmp: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // rename 成功后为无害 no-op
	if _, err := tmp.Write(buf); err != nil {
		tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpName, m.Path()); err != nil {
		return nil, fmt.Errorf("lease rename: %w", err)
	}
	return &l, nil
}

// processAlive 是默认的持有者存活判定（kill(pid,0) 语义；权限不足视为
// 存活——宁可保守地认为持有者在，也不误抢）。
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	// Signal 0：仅做存在性检查。
	return p.Signal(syscall.Signal(0)) == nil
}
