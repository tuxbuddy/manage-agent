// Package lease 实现宿主侧本地探针租约（/run/system-monitor-probe/probe.lease，
// manage-agent#20 / system-monitor docs/probe-ownership.md）。
//
// 跨仓契约（system-monitor 侧只读，与 system-monitor#55 远端租约读取同口径）：
//   - 租约文件为 JSON 对象，字段：owner（如 "manage-agent/ebpf-sensor"）、
//     pid（持有者进程）、starttime（持有者进程启动以来的时钟节拍，
//     /proc/<pid>/stat 第 22 字段；旧格式写入方可能缺失）、probes（持有的
//     探针名列表）、budget_bytes、acquired_at / expires_at（RFC3339 UTC）；
//   - 读取方按顺序校验：expires_at 未过期 → pid 存活（kill(pid,0) 语义）→
//     starttime 身份一致（存在时）。任一失败即视为失效（可被回收），持有者
//     崩溃不会死锁；
//   - starttime 缺失（旧格式）或读取不可用（非 Linux 无 /proc、hidepid 等
//     权限问题）时退化为「仅 pid 存活」判定，状态标记 degraded——保守地认为
//     持有者在，宁可晚回收也不误抢（与 kill(pid,0) EPERM=alive 同一保守口径）；
//     starttime 与当前进程不一致说明 PID 已被无关进程复用，必须判死；
//   - system-monitor 读到租约被占用时返回 quality=unsupported + 占用者说明；
//   - 写入方（本仓 ebpf-sensor）在挂载常驻探针前 Acquire、卸载/退出时
//     Release，运行期间按 TTL/3 周期 Renew。
//
// 并发与崩溃语义（manage-agent#49）：
//   - 写入采用「同目录临时文件 + rename」原子替换：任何时刻（含写入方被
//     SIGKILL、断电）租约文件要么是旧完整内容、要么是新完整内容，读取方
//     不会看到半截 JSON；写入方崩溃最多留下 .probe.lease-* 临时文件残留，
//     不影响后续读写；
//   - Acquire/Renew/Release 在进程内由互斥锁串行，跨进程由 flock(2) 对
//     同目录 probe.lease.lock 独占锁串行「检查 + 写入」临界区：多实例同时
//     抢占只有一个赢家，其余拿到结构化 HeldError。锁随进程退出（fd 关闭）
//     由内核自动释放，写入方崩溃不残留死锁；
//   - 同进程内同 owner 重复 Acquire 视为续写（幂等，重启覆盖自身残留）；
//     不同 owner 只有在租约失效（过期 / 持有者死亡或 PID 复用 / 文件损坏）
//     时才能回收。
package lease

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

// lockSuffix 是跨进程 flock 锁文件后缀（与租约文件同目录）。
const lockSuffix = ".lock"

// lockWaitTimeout 是跨进程抢锁的最长等待：超过视为有异常竞争方，显式报错
// 而不是无限挂起（正常临界区只有一次读 + 一次原子写，微秒级）。
const lockWaitTimeout = 5 * time.Second

// Lease 是租约文件的用户态形态（跨仓 JSON 契约）。
type Lease struct {
	Owner  string   `json:"owner"`
	PID    int      `json:"pid"`
	Probes []string `json:"probes"`
	// StartTime 是持有者进程启动以来的时钟节拍（/proc/<pid>/stat 第 22
	// 字段），用于防 PID 复用：pid 存活但 starttime 不一致即视为持有者
	// 已死。0 / 缺失表示写入方无法获取（旧格式或 /proc 不可读），读取方
	// 退化为仅 pid 判定并标记 degraded。
	StartTime   uint64 `json:"starttime,omitempty"`
	BudgetBytes int64  `json:"budget_bytes"`
	AcquiredAt  string `json:"acquired_at"`
	ExpiresAt   string `json:"expires_at"`
}

// HeldError 表示租约被其他存活持有者占用。
type HeldError struct {
	Lease Lease
}

func (e *HeldError) Error() string {
	return fmt.Sprintf("probe lease held by %s (pid %d) until %s; probes=%v",
		e.Lease.Owner, e.Lease.PID, e.Lease.ExpiresAt, e.Lease.Probes)
}

// Manager 管理租约文件（路径、时钟、存活判定、starttime 读取均可注入以便单测）。
type Manager struct {
	path string
	now  func() time.Time
	// alive 判定持有者进程是否存活（默认 kill(pid,0) 语义）。
	alive func(pid int) bool
	// starttime 读取进程启动时钟节拍（默认 /proc/<pid>/stat 第 22 字段）；
	// 返回 ok=false 表示不可用（非 Linux / 权限不足），按保守口径降级。
	starttime func(pid int) (uint64, bool)

	mu sync.Mutex
}

// New 构造使用默认路径与真实时钟的 Manager；path 为空取 DefaultPath。
func New(path string) *Manager {
	return &Manager{
		path:      path,
		now:       time.Now,
		alive:     processAlive,
		starttime: processStarttime,
	}
}

// NewForTest 构造注入时钟与存活判定的 Manager（单测）。
func NewForTest(path string, now func() time.Time, alive func(pid int) bool) *Manager {
	if now == nil {
		now = time.Now
	}
	if alive == nil {
		alive = processAlive
	}
	return &Manager{
		path:      path,
		now:       now,
		alive:     alive,
		starttime: processStarttime,
	}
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
	Held     bool   // 被有效持有（未过期且持有者存活、身份一致）
	Occupied bool   // 文件存在但按存活/过期规则已失效（可回收）
	Missing  bool   // 无租约文件
	Stale    bool   // JSON 损坏
	// Degraded 表示存活判定退化为「仅 pid」（租约缺 starttime 或 /proc
	// 不可读）：当前保守视为持有，但无法防御 PID 复用。
	Degraded bool
	Lease    Lease  // 文件内容（存在时）
	Reason   string // 状态说明（结构化输出用）
}

// Inspect 读取并判定当前租约状态（不修改文件；读取侧不加锁——写入方保证
// rename 原子，读取方任何时刻看到的都是完整内容）。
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
	alive, degraded, why := m.holderIdentity(l)
	if !alive {
		return State{Occupied: true, Lease: l, Reason: why}
	}
	reason := "held by " + l.Owner
	if degraded {
		reason += " (" + why + ")"
	}
	return State{Held: true, Degraded: degraded, Lease: l, Reason: reason}
}

// holderIdentity 判定租约持有者身份是否仍然有效，返回（存活、是否降级、
// 说明）。校验顺序与跨仓读取方一致：pid 存活 → starttime 身份一致。
//
//   - pid 已死：判死（说明含 "not alive"）；
//   - 租约缺 starttime（旧格式）或 starttime 读取不可用（/proc 缺失、
//     hidepid 权限）：保守判活但 degraded——宁可晚回收也不误抢；
//   - starttime 与当前进程不一致：PID 已被无关进程复用，判死。
func (m *Manager) holderIdentity(l Lease) (alive, degraded bool, why string) {
	if !m.alive(l.PID) {
		return false, false, fmt.Sprintf("holder pid %d not alive", l.PID)
	}
	if l.StartTime == 0 {
		return true, true, "lease has no starttime (legacy format); pid-only liveness"
	}
	cur, ok := m.starttime(l.PID)
	if !ok {
		return true, true, "starttime unreadable (/proc unavailable or permission denied); pid-only liveness"
	}
	if cur != l.StartTime {
		return false, false, fmt.Sprintf("pid %d reused by unrelated process (starttime %d != lease %d)",
			l.PID, cur, l.StartTime)
	}
	return true, false, ""
}

// Acquire 获取租约。已有租约被有效持有时返回 *HeldError（结构化占用者
// 说明，供上层输出 quality=unsupported 语义）；失效（过期/持有者死亡或
// PID 复用/损坏）则回收重写。跨进程经 flock 串行，多实例并发只有一个赢家。
func (m *Manager) Acquire(owner string, pid int, probes []string, ttl time.Duration, budgetBytes int64) (*Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var l *Lease
	err := m.withFileLock(func() error {
		st := m.inspectLocked()
		if st.Held && st.Lease.Owner != owner {
			return &HeldError{Lease: st.Lease}
		}
		// 同 owner 重复 Acquire：视为续写（幂等，重启动场景覆盖自身残留）。
		var werr error
		l, werr = m.writeLocked(owner, pid, probes, ttl, budgetBytes)
		return werr
	})
	if err != nil {
		return nil, err
	}
	return l, nil
}

// Renew 续约：仅持有者本人（owner+pid 与现有租约一致，含已过期但未易主
// 的租约）且身份校验通过；无租约、损坏或他人持有（含同 owner 异 pid 的
// 冒名、pid 被复用）返回错误。
func (m *Manager) Renew(owner string, pid int, ttl time.Duration) (*Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var l *Lease
	err := m.withFileLock(func() error {
		st := m.inspectLocked()
		if st.Missing {
			return errors.New("no lease to renew")
		}
		if st.Stale {
			return errors.New("lease file corrupted; renew refused")
		}
		if st.Lease.Owner != owner || st.Lease.PID != pid {
			return &HeldError{Lease: st.Lease}
		}
		alive, _, why := m.holderIdentity(st.Lease)
		if !alive {
			return fmt.Errorf("renew refused: %s", why)
		}
		var werr error
		l, werr = m.writeLocked(owner, pid, st.Lease.Probes, ttl, st.Lease.BudgetBytes)
		return werr
	})
	if err != nil {
		return nil, err
	}
	return l, nil
}

// Release 释放租约：仅当文件内容与 owner（及 pid）匹配时删除；
// 无租约/他人持有为幂等 no-op。
func (m *Manager) Release(owner string, pid int) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.withFileLock(func() error {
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
	})
}

// withFileLock 以 flock(2) 独占锁串行化跨进程的「检查 + 写入」临界区。
// 锁文件为 <lease>.lock（与租约同目录）：flock 绑定在打开的 fd 上，进程
// 崩溃（fd 关闭）时内核自动释放，不留死锁。非阻塞重试带截止时间，避免
// 异常竞争方导致无限挂起。
func (m *Manager) withFileLock(fn func() error) error {
	dir := filepath.Dir(m.Path())
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("lease lock dir: %w", err)
	}
	lf, err := os.OpenFile(m.Path()+lockSuffix, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return fmt.Errorf("lease lock open: %w", err)
	}
	defer lf.Close()

	deadline := time.Now().Add(lockWaitTimeout)
	for {
		err = syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("lease lock: %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("lease lock: timed out after %s waiting for competing writer", lockWaitTimeout)
		}
		time.Sleep(time.Millisecond)
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN) // 解锁失败无碍：关闭 fd 即释放
	return fn()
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
	// 记录持有者 starttime 作为进程身份（防 PID 复用）；读不到时留 0，
	// 读取方按旧格式降级为仅 pid 判定（见包文档）。
	if ticks, ok := m.starttime(pid); ok {
		l.StartTime = ticks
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
	// 清理崩溃残留的临时文件：本函数始终在 flock 临界区内执行，此刻出现的
	// .probe.lease-* 只能是上一个写入方在 rename 前被 SIGKILL/断电留下的，
	// 不会属于任何并发写入方（best-effort，失败不影响本次写入）。
	if entries, rerr := os.ReadDir(dir); rerr == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".probe.lease-") {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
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

// processAlive 是默认的持有者存活判定（kill(pid,0) 语义）。
// EPERM 表示进程存在但信号权限不足（持有者以更高权限运行）——保守视为
// 存活，宁可晚回收也不误抢；其余错误（ESRCH 等）视为已死。
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	// Signal 0：仅做存在性检查。
	err = p.Signal(syscall.Signal(0))
	if err == nil {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == syscall.EPERM {
		return true
	}
	return false
}

// processStarttime 读取 /proc/<pid>/stat 第 22 字段（starttime：进程启动
// 以来的时钟节拍），作为 pid 之外的第二重进程身份，防 PID 复用。
// /proc 不存在（非 Linux 平台）或读取失败（hidepid 等权限问题）返回
// ok=false，调用方按保守口径降级为仅 pid 判定。
func processStarttime(pid int) (uint64, bool) {
	if pid <= 0 {
		return 0, false
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, false
	}
	// comm 字段（第 2 字段）可能含空格与右括号，取最后一个 ')' 之后的
	// 部分再切字段：其首字段是第 3 字段（state），starttime 是第 22 字段。
	s := string(b)
	i := strings.LastIndex(s, ")")
	if i < 0 || i+1 >= len(s) {
		return 0, false
	}
	fields := strings.Fields(s[i+1:])
	if len(fields) < 20 { // 下标 19 = 第 22 字段
		return 0, false
	}
	v, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
