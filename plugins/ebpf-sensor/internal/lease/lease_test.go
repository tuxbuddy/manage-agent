package lease

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// newTestManager 构造注入时钟与存活判定的 Manager（租约文件落在临时目录）。
func newTestManager(t *testing.T, now func() time.Time, alive func(pid int) bool) (*Manager, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "run", "system-monitor-probe", "probe.lease")
	return NewForTest(path, now, alive), path
}

func TestAcquireAndInspect(t *testing.T) {
	now := time.Unix(1700000000, 0)
	clock := now
	m, path := newTestManager(t, func() time.Time { return clock }, func(int) bool { return true })

	// 无租约：Missing。
	st := m.Inspect()
	if !st.Missing {
		t.Fatalf("初始应为 Missing: %+v", st)
	}

	// Acquire 成功，文件按契约序列化。
	l, err := m.Acquire(OwnerSensor, 4242, []string{"sched", "blockio"}, time.Minute, 32<<20)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if l.Owner != OwnerSensor || l.PID != 4242 || l.BudgetBytes != 32<<20 {
		t.Fatalf("租约字段错误: %+v", l)
	}
	if !endsUTC(t, l.AcquiredAt) || !endsUTC(t, l.ExpiresAt) {
		t.Fatal("时间应为 RFC3339 UTC")
	}

	// 契约字段名核对（system-monitor 读取的 JSON 形状）。
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("租约文件必须是 JSON 对象: %v", err)
	}
	for _, k := range []string{"owner", "pid", "probes", "budget_bytes", "acquired_at", "expires_at"} {
		if _, ok := doc[k]; !ok {
			t.Fatalf("契约字段 %s 缺失: %s", k, raw)
		}
	}

	// 有效持有：Held。
	st = m.Inspect()
	if !st.Held || st.Lease.PID != 4242 {
		t.Fatalf("应为 Held: %+v", st)
	}
}

func endsUTC(t *testing.T, s string) bool {
	t.Helper()
	_, err := time.Parse(time.RFC3339, s)
	return err == nil
}

func TestAcquireMutualExclusion(t *testing.T) {
	m, _ := newTestManager(t, func() time.Time { return time.Unix(1700000000, 0) }, func(int) bool { return true })
	if _, err := m.Acquire(OwnerSensor, 100, []string{"sched"}, time.Minute, 0); err != nil {
		t.Fatal(err)
	}
	// 其他持有者（存活）→ 结构化 HeldError。
	_, err := m.Acquire("system-monitor/probe-helper", 200, []string{"sched_switch"}, time.Minute, 0)
	var held *HeldError
	if !errors.As(err, &held) {
		t.Fatalf("应返回 HeldError，got %v", err)
	}
	if held.Lease.Owner != OwnerSensor || held.Lease.PID != 100 {
		t.Fatalf("占用者说明错误: %+v", held.Lease)
	}
}

func TestAcquireReclaimsExpired(t *testing.T) {
	clock := time.Unix(1700000000, 0)
	m, _ := newTestManager(t, func() time.Time { return clock }, func(int) bool { return true })
	if _, err := m.Acquire("someone-else", 100, []string{"x"}, time.Minute, 0); err != nil {
		t.Fatal(err)
	}
	// 时间前进越过 expires_at → 过期可回收。
	clock = clock.Add(2 * time.Minute)
	l, err := m.Acquire(OwnerSensor, 300, []string{"sched"}, time.Minute, 0)
	if err != nil {
		t.Fatalf("过期租约应可回收: %v", err)
	}
	if l.Owner != OwnerSensor {
		t.Fatalf("新持有者错误: %+v", l)
	}
}

func TestAcquireReclaimsDeadHolder(t *testing.T) {
	alive := map[int]bool{100: true}
	m, _ := newTestManager(t, func() time.Time { return time.Unix(1700000000, 0) }, func(pid int) bool { return alive[pid] })
	if _, err := m.Acquire("someone-else", 100, []string{"x"}, time.Minute, 0); err != nil {
		t.Fatal(err)
	}
	// 持有者被 SIGKILL：存活判定翻转 → 立即可回收（不死锁）。
	alive[100] = false
	if _, err := m.Acquire(OwnerSensor, 200, []string{"sched"}, time.Minute, 0); err != nil {
		t.Fatalf("死亡持有者的租约应可回收: %v", err)
	}
}

func TestRenewRules(t *testing.T) {
	clock := time.Unix(1700000000, 0)
	alive := map[int]bool{100: true, 200: true}
	m, _ := newTestManager(t, func() time.Time { return clock }, func(pid int) bool { return alive[pid] })
	if _, err := m.Acquire(OwnerSensor, 100, []string{"sched", "reclaim"}, time.Minute, 8<<20); err != nil {
		t.Fatal(err)
	}

	// 本人续约：保留 probes/budget，刷新 expires_at。
	l, err := m.Renew(OwnerSensor, 100, 2*time.Minute)
	if err != nil {
		t.Fatalf("Renew: %v", err)
	}
	if len(l.Probes) != 2 || l.BudgetBytes != 8<<20 {
		t.Fatalf("续约丢失字段: %+v", l)
	}
	exp, _ := time.Parse(time.RFC3339, l.ExpiresAt)
	if !exp.Equal(clock.Add(2 * time.Minute)) {
		t.Fatalf("expires_at 未刷新: %s", l.ExpiresAt)
	}

	// 同 owner 异 pid（冒名）拒绝。
	if _, err := m.Renew(OwnerSensor, 200, time.Minute); !errors.As(err, new(*HeldError)) {
		t.Fatalf("异 pid 续约应拒绝: %v", err)
	}
	// 他人持有（存活）拒绝。
	if _, err := m.Renew("system-monitor", 200, time.Minute); !errors.As(err, new(*HeldError)) {
		t.Fatalf("他人续约应拒绝: %v", err)
	}

	// 持有者死亡后不可续（应走 Acquire 回收路径）。
	alive[100] = false
	if _, err := m.Renew(OwnerSensor, 100, time.Minute); err == nil {
		t.Fatal("死亡持有者续约应失败")
	}
}

func TestReleaseRules(t *testing.T) {
	alive := map[int]bool{100: true}
	m, path := newTestManager(t, func() time.Time { return time.Unix(1700000000, 0) }, func(pid int) bool { return alive[pid] })
	if _, err := m.Acquire(OwnerSensor, 100, []string{"sched"}, time.Minute, 0); err != nil {
		t.Fatal(err)
	}

	// 他人 Release：no-op（不动持有者）。
	if err := m.Release("system-monitor", 200); err != nil {
		t.Fatalf("他人 Release 应幂等: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("他人 Release 不应删除文件")
	}

	// 本人 Release：删除。
	if err := m.Release(OwnerSensor, 100); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("Release 后文件应不存在")
	}
	// 幂等。
	if err := m.Release(OwnerSensor, 100); err != nil {
		t.Fatalf("重复 Release 应幂等: %v", err)
	}
}

func TestCorruptedLeaseIsReclaimable(t *testing.T) {
	m, path := newTestManager(t, func() time.Time { return time.Unix(1700000000, 0) }, func(int) bool { return true })
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{not-json"), 0o644); err != nil {
		t.Fatal(err)
	}
	st := m.Inspect()
	if !st.Stale {
		t.Fatalf("损坏文件应标记 Stale: %+v", st)
	}
	// 可被回收重写。
	if _, err := m.Acquire(OwnerSensor, 1, []string{"sched"}, time.Minute, 0); err != nil {
		t.Fatalf("损坏租约应可回收: %v", err)
	}
}

func TestConcurrentAcquireSingleHolder(t *testing.T) {
	m, _ := newTestManager(t, func() time.Time { return time.Unix(1700000000, 0) }, func(int) bool { return true })
	var wg sync.WaitGroup
	winners := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(owner string) {
			defer wg.Done()
			if _, err := m.Acquire(owner, 1, []string{"sched"}, time.Minute, 0); err == nil {
				winners <- owner
			}
		}("owner-" + string(rune('a'+i)))
	}
	wg.Wait()
	close(winners)
	n := 0
	for range winners {
		n++
	}
	if n != 1 {
		t.Fatalf("并发 Acquire 应只有 1 个赢家（同进程锁互斥），实际 %d", n)
	}
}

func TestTempFileNoResidue(t *testing.T) {
	m, path := newTestManager(t, func() time.Time { return time.Unix(1700000000, 0) }, func(int) bool { return true })
	for i := 0; i < 5; i++ {
		if _, err := m.Acquire(OwnerSensor, 1, []string{"sched"}, time.Minute, 0); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		// 允许租约本体与跨进程 flock 锁文件；写入临时文件不得残留。
		if e.Name() != "probe.lease" && e.Name() != "probe.lease.lock" {
			t.Fatalf("临时文件残留: %s", e.Name())
		}
	}
}

// ---- #49：starttime 身份校验（PID 复用）----

// TestPIDReuseStarttimeMismatch 核心用例：pid 被内核复用给无关进程后，
// kill(pid,0) 仍报存活，但 starttime 与租约记录不一致 → 判死、可回收。
func TestPIDReuseStarttimeMismatch(t *testing.T) {
	now := time.Unix(1700000000, 0)
	m, path := newTestManager(t, func() time.Time { return now }, func(int) bool { return true })
	// 注入 starttime：初始与租约一致，随后「复用」为另一个值。
	ticks := uint64(4242)
	m.starttime = func(int) (uint64, bool) { return ticks, true }

	if _, err := m.Acquire("someone-else", 100, []string{"x"}, time.Minute, 0); err != nil {
		t.Fatal(err)
	}
	// starttime 一致：有效持有。
	if st := m.Inspect(); !st.Held || st.Degraded {
		t.Fatalf("starttime 一致应为有效持有: %+v", st)
	}

	// PID 被复用：同 pid 存活但 starttime 变化 → 判死。
	ticks = 9999
	st := m.Inspect()
	if st.Held {
		t.Fatalf("starttime 不一致（PID 复用）不应视为持有: %+v", st)
	}
	if !st.Occupied || !strings.Contains(st.Reason, "reused") {
		t.Fatalf("应标记为 PID 复用可回收: %+v", st)
	}
	// 可被其他 owner 立即回收（无需等过期）。
	if _, err := m.Acquire(OwnerSensor, 200, []string{"sched"}, time.Minute, 0); err != nil {
		t.Fatalf("PID 复用的租约应可回收: %v", err)
	}
	// 回收后新租约记录新持有者的 starttime。
	var l Lease
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatal(err)
	}
	if l.StartTime != 9999 {
		t.Fatalf("新租约应记录当前 starttime: %+v", l)
	}
}

// TestStarttimeMissingDegraded 向后兼容：旧格式租约无 starttime →
// 退化为仅 pid 判定，仍有效但状态标记 degraded。
func TestStarttimeMissingDegraded(t *testing.T) {
	m, path := newTestManager(t, func() time.Time { return time.Unix(1700000000, 0) }, func(int) bool { return true })
	m.starttime = func(int) (uint64, bool) { return 7, true }
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	// 旧格式：无 starttime 字段。
	old := `{"owner":"legacy-writer","pid":100,"probes":["sched"],"budget_bytes":0,` +
		`"acquired_at":"2026-01-01T00:00:00Z","expires_at":"2999-01-01T00:00:00Z"}`
	if err := os.WriteFile(path, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	st := m.Inspect()
	if !st.Held {
		t.Fatalf("旧格式租约应仍有效（仅 pid 判定）: %+v", st)
	}
	if !st.Degraded {
		t.Fatalf("缺少 starttime 应标记 degraded: %+v", st)
	}
	if !strings.Contains(st.Reason, "no starttime") {
		t.Fatalf("原因应说明无 starttime: %q", st.Reason)
	}
}

// TestStarttimeUnreadableDegraded 保守口径：starttime 读取不可用
// （非 Linux / hidepid 权限）时按仅 pid 判定并降级，不误判死亡。
func TestStarttimeUnreadableDegraded(t *testing.T) {
	m, _ := newTestManager(t, func() time.Time { return time.Unix(1700000000, 0) }, func(int) bool { return true })
	m.starttime = func(int) (uint64, bool) { return 0, false } // /proc 不可读
	if _, err := m.Acquire(OwnerSensor, 100, []string{"sched"}, time.Minute, 0); err != nil {
		t.Fatal(err)
	}
	st := m.Inspect()
	if !st.Held {
		t.Fatalf("starttime 不可读应保守判活: %+v", st)
	}
	if !st.Degraded {
		t.Fatalf("starttime 不可读应标记 degraded: %+v", st)
	}
}

// TestRenewRefusedOnPIDReuse 续约同样校验 starttime：pid 被复用后
// 冒名者（同 owner 同 pid 的残留租约）不能续约。
func TestRenewRefusedOnPIDReuse(t *testing.T) {
	clock := time.Unix(1700000000, 0)
	m, _ := newTestManager(t, func() time.Time { return clock }, func(int) bool { return true })
	ticks := uint64(100)
	m.starttime = func(int) (uint64, bool) { return ticks, true }
	if _, err := m.Acquire(OwnerSensor, 100, []string{"sched"}, time.Minute, 0); err != nil {
		t.Fatal(err)
	}
	// PID 复用：starttime 变化 → 续约拒绝。
	ticks = 200
	if _, err := m.Renew(OwnerSensor, 100, time.Minute); err == nil {
		t.Fatal("starttime 不一致（PID 复用）时续约应被拒绝")
	}
}
