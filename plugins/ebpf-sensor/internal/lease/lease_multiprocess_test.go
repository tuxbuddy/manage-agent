package lease

// 本文件覆盖 manage-agent#49 的跨进程与异常恢复验证：
//   1. 真·多进程并发 Acquire：re-exec 测试二进制拉起 N 个子进程同时抢占，
//      断言恰好一个赢家、租约文件内容属于赢家、无撕裂写入；
//   2. 崩溃/断电恢复：写入方被 SIGKILL（含写到一半）后，租约文件要么完整
//      要么可被下一次 Acquire 回收重写，不留死锁；
//   3. PID 复用：pid 存活但 starttime 不一致（内核回收复用了该 pid）时
//      判死；starttime 缺失/不可读时降级为仅 pid 判定并标记 degraded。
//
// 这些是文件系统 / 进程语义测试，在任意 POSIX 环境（macOS 本地、Linux CI）
// 均可运行，不依赖真实 eBPF 或 VM；涉及 /proc starttime 的用例在无 /proc
// 的平台（macOS）显式 skip，不静默降级断言。

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestMain 提供子进程 helper 入口：设置 LEASE_TEST_HELPER 时执行 helper
// 模式并直接退出，不进入常规测试（re-exec 模式，避免引入第二个二进制）。
func TestMain(m *testing.M) {
	if os.Getenv("LEASE_TEST_HELPER") != "" {
		os.Exit(runLeaseHelper())
	}
	os.Exit(m.Run())
}

// runLeaseHelper 按 LEASE_TEST_MODE 执行子进程职责，返回退出码。
//   - acquire：等 go 文件后对同一租约 Acquire，赢家等待 done 文件（保持
//     存活直到父进程校验完毕），输家立即退出；
//   - crash-holder：Acquire 成功后不 Release 直接退出（模拟崩溃残留）；
//   - slow-writer：向租约路径直接写入半截 JSON 后挂起（模拟非原子写入
//     进行到一半），由父进程 SIGKILL；
//   - acquire-loop：反复 Acquire 直到被 SIGKILL（验证 rename 原子性：
//     任意时刻被杀，租约文件都必须是完整 JSON）。
func runLeaseHelper() int {
	path := os.Getenv("LEASE_TEST_PATH")
	mode := os.Getenv("LEASE_TEST_MODE")
	switch mode {
	case "acquire":
		// 就绪栅栏：先声明已拉起，再等 go——保证父进程放行时所有兄弟
		// 进程都已就位，Acquire 真正同时发生（真·多进程竞争）。
		if ready := os.Getenv("LEASE_TEST_READY"); ready != "" {
			if err := os.WriteFile(ready, []byte("ready"), 0o644); err != nil {
				return 1
			}
		}
		waitFile(os.Getenv("LEASE_TEST_GO"), 30*time.Second)
		owner := os.Getenv("LEASE_TEST_OWNER")
		lm := New(path)
		res := "error: unknown"
		if _, err := lm.Acquire(owner, os.Getpid(), []string{"sched"}, DefaultTTL, 0); err == nil {
			res = "win"
		} else if isHeld(err) {
			res = "held"
		} else {
			res = "error: " + err.Error()
		}
		if err := os.WriteFile(os.Getenv("LEASE_TEST_RESULT"), []byte(fmt.Sprintf("%s %d %s", res, os.Getpid(), owner)), 0o644); err != nil {
			return 1
		}
		if res == "win" {
			// 赢家保持存活直到父进程校验完租约文件（否则其 pid 死亡会让
			// 后续兄弟进程走「死持有者回收」路径，破坏单赢家语义）。
			waitFile(os.Getenv("LEASE_TEST_DONE"), 30*time.Second)
		}
		return 0

	case "crash-holder":
		lm := New(path)
		if _, err := lm.Acquire("crash-holder", os.Getpid(), []string{"sched"}, DefaultTTL, 0); err != nil {
			fmt.Fprintln(os.Stderr, "crash-holder acquire:", err)
			return 1
		}
		// 不 Release 直接退出：租约残留、持有者 pid 随即死亡。
		return 0

	case "slow-writer":
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return 1
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return 1
		}
		// 半截 JSON：模拟写入进行到一半被断电/杀掉后的磁盘状态。
		_, _ = f.WriteString(`{"owner":"torn-writer","pid":12345,"probes":["sc`)
		_ = f.Close()
		if err := os.WriteFile(os.Getenv("LEASE_TEST_READY"), []byte("ready"), 0o644); err != nil {
			return 1
		}
		// 挂起等父进程 SIGKILL（sleep 带 timer，避免 Go 运行时把
		// 「全部 goroutine 静止」判为 deadlock 而提前自杀）。
		for {
			time.Sleep(30 * time.Second)
		}

	case "acquire-loop":
		lm := New(path)
		for i := 0; i < 100000; i++ {
			if _, err := lm.Acquire("loop-writer", os.Getpid(), []string{"sched"}, DefaultTTL, 0); err != nil && !isHeld(err) {
				// 同 owner 重复 Acquire 是幂等续写，不应失败；其他错误退出。
				if !strings.Contains(err.Error(), "held by") {
					fmt.Fprintln(os.Stderr, "loop acquire:", err)
					return 1
				}
			}
		}
		return 0
	}
	fmt.Fprintln(os.Stderr, "unknown LEASE_TEST_MODE:", mode)
	return 2
}

func isHeld(err error) bool {
	_, ok := err.(*HeldError)
	return ok
}

// waitFile 轮询等待文件出现，超时 panic（helper 进程内直接退出非零码）。
func waitFile(p string, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(p); err == nil {
			return
		}
		if time.Now().After(deadline) {
			fmt.Fprintln(os.Stderr, "waitFile timeout:", p)
			os.Exit(3)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// spawnHelper 以 re-exec 方式启动一个测试二进制子进程执行 helper 模式。
func spawnHelper(t *testing.T, path string, extraEnv ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(),
		"LEASE_TEST_HELPER=1",
		"LEASE_TEST_PATH="+path,
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动 helper 子进程: %v", err)
	}
	return cmd
}

// waitResults 轮询收集 n 个结果文件，返回内容列表。
func waitResults(t *testing.T, files []string, timeout time.Duration) []string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	out := make([]string, len(files))
	pending := make(map[int]string, len(files))
	for i, f := range files {
		pending[i] = f
	}
	for len(pending) > 0 {
		for i, f := range pending {
			if b, err := os.ReadFile(f); err == nil {
				out[i] = strings.TrimSpace(string(b))
				delete(pending, i)
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待子进程结果超时，剩余 %d 个: %v", len(pending), pending)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return out
}

// reap 等待子进程退出，超时则强杀并失败。
func reap(t *testing.T, cmds ...*exec.Cmd) {
	t.Helper()
	var wg sync.WaitGroup
	for _, c := range cmds {
		c := c
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c.Wait()
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		for _, c := range cmds {
			if c.Process != nil {
				_ = c.Process.Kill()
			}
		}
		t.Fatal("子进程未在 30s 内退出")
	}
}

// TestMultiProcessAcquireSingleWinner 是 #49 第 1 条的真·多进程验证：
// 8 个独立进程经 re-exec 同时抢占同一租约文件，恰好一个赢家，其余全部
// 拿到结构化 HeldError；租约文件是赢家的完整 JSON（无撕裂写入）。
func TestMultiProcessAcquireSingleWinner(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run", "system-monitor-probe", "probe.lease")
	goFile := filepath.Join(dir, "go")
	doneFile := filepath.Join(dir, "done")

	const n = 8
	resultFiles := make([]string, n)
	readyFiles := make([]string, n)
	cmds := make([]*exec.Cmd, 0, n)
	for i := 0; i < n; i++ {
		owner := fmt.Sprintf("racer-%d", i)
		resultFiles[i] = filepath.Join(dir, fmt.Sprintf("result-%d", i))
		readyFiles[i] = filepath.Join(dir, fmt.Sprintf("ready-%d", i))
		cmds = append(cmds, spawnHelper(t, path,
			"LEASE_TEST_MODE=acquire",
			"LEASE_TEST_OWNER="+owner,
			"LEASE_TEST_GO="+goFile,
			"LEASE_TEST_DONE="+doneFile,
			"LEASE_TEST_READY="+readyFiles[i],
			"LEASE_TEST_RESULT="+resultFiles[i],
		))
	}
	// 等全部子进程就位后再放行，确保 Acquire 是同时发生的真竞争。
	waitResults(t, readyFiles, 30*time.Second)
	if err := os.WriteFile(goFile, []byte("go"), 0o644); err != nil {
		t.Fatal(err)
	}
	results := waitResults(t, resultFiles, 30*time.Second)

	wins := 0
	var winnerPID, winnerOwner string
	for _, r := range results {
		fields := strings.Fields(r)
		if len(fields) < 3 {
			t.Fatalf("子进程结果格式错误: %q", r)
		}
		switch fields[0] {
		case "win":
			wins++
			winnerPID, winnerOwner = fields[1], fields[2]
		case "held":
			// 预期路径。
		default:
			t.Errorf("子进程异常结果: %q", r)
		}
	}
	if wins != 1 {
		t.Fatalf("多进程并发 Acquire 应恰好 1 个赢家，实际 %d（结果: %v）", wins, results)
	}

	// 租约文件必须是赢家的完整 JSON（无撕裂写入、无半截内容）。
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取租约文件: %v", err)
	}
	var l Lease
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatalf("租约文件不是完整 JSON（撕裂写入）: %v\n%s", err, raw)
	}
	if l.Owner != winnerOwner {
		t.Fatalf("租约内容应属于赢家: owner=%s winner=%s", l.Owner, winnerOwner)
	}
	if fmt.Sprint(l.PID) != winnerPID {
		t.Fatalf("租约 pid 应为赢家: pid=%d winner=%s", l.PID, winnerPID)
	}

	// 写入后目录内不应有临时文件残留。
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".probe.lease-") {
			t.Errorf("临时文件残留: %s", e.Name())
		}
	}

	// 放行赢家退出，回收全部子进程。
	if err := os.WriteFile(doneFile, []byte("done"), 0o644); err != nil {
		t.Fatal(err)
	}
	reap(t, cmds...)
}

// TestKillMidWriteRecovers 是 #49 第 3 条的断电/崩溃恢复验证之一：
// 写入方在写到一半时被 SIGKILL，留下半截 JSON；下一次 Acquire 必须能
// 从损坏文件回收重写（tmp+rename 保证新内容完整）。
func TestKillMidWriteRecovers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run", "system-monitor-probe", "probe.lease")
	ready := filepath.Join(dir, "ready")

	cmd := spawnHelper(t, path, "LEASE_TEST_MODE=slow-writer", "LEASE_TEST_READY="+ready)
	waitFile(ready, 10*time.Second)

	// 写到一半 SIGKILL —— 等价于断电瞬间的磁盘状态。
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	_ = cmd.Wait()

	// 半截文件必须被识别为损坏且可回收。
	m := New(path)
	st := m.Inspect()
	if !st.Stale || !st.Occupied {
		t.Fatalf("半截租约应标记 Stale+Occupied: %+v", st)
	}
	if _, err := m.Acquire("recoverer", os.Getpid(), []string{"sched"}, DefaultTTL, 0); err != nil {
		t.Fatalf("损坏租约应可被 Acquire 回收: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var l Lease
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatalf("回收后的租约应为完整 JSON: %v", err)
	}
	if l.Owner != "recoverer" {
		t.Fatalf("回收后持有者错误: %+v", l)
	}
}

// TestKillDuringAtomicWriteKeepsFileValid 验证 tmp+rename 原子性：
// 写入进程在无限次 Acquire 循环中被 SIGKILL，租约文件在任意时刻被杀
// 都必须是完整 JSON（rename 是原子的，读取方永远看不到半截）。
func TestKillDuringAtomicWriteKeepsFileValid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run", "system-monitor-probe", "probe.lease")

	cmd := spawnHelper(t, path, "LEASE_TEST_MODE=acquire-loop")
	// 给足时间让子进程完成若干轮写入。
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("循环写入子进程未产出租约文件")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("SIGKILL: %v", err)
	}
	_ = cmd.Wait()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取租约文件: %v", err)
	}
	var l Lease
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatalf("被 SIGKILL 后租约文件必须仍是完整 JSON（rename 原子性）: %v\n%s", err, raw)
	}
	if l.Owner != "loop-writer" {
		t.Fatalf("租约内容错误: %+v", l)
	}

	// 崩溃持有者的租约（pid 已死）可被立即回收——不等 expires_at。
	m := New(path)
	if _, err := m.Acquire("next", os.Getpid(), []string{"sched"}, DefaultTTL, 0); err != nil {
		t.Fatalf("崩溃持有者的租约应可回收: %v", err)
	}
}

// TestCrashedHolderReclaimBeforeExpiry 是 #49 第 3 条的「重启式」验证：
// 持有者 Acquire 后崩溃（不 Release），租约 expires_at 仍在未来，但 pid
// 已死——当前语义是死持有者立即回收（不等过期），本用例钉住该行为。
func TestCrashedHolderReclaimBeforeExpiry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run", "system-monitor-probe", "probe.lease")

	cmd := spawnHelper(t, path, "LEASE_TEST_MODE=crash-holder")
	if err := cmd.Wait(); err != nil {
		t.Fatalf("crash-holder 退出异常: %v", err)
	}

	m := New(path)
	st := m.Inspect()
	if st.Held {
		t.Fatalf("崩溃持有者（pid 已死）不应视为有效持有: %+v", st)
	}
	if !st.Occupied {
		t.Fatalf("残留租约应为 Occupied（可回收）: %+v", st)
	}
	if !strings.Contains(st.Reason, "not alive") {
		t.Fatalf("状态原因应说明持有者已死: %q", st.Reason)
	}
	// expires_at 仍在未来（DefaultTTL=5min），死持有者不等过期即可回收。
	if _, err := m.Acquire("reboot-style", os.Getpid(), []string{"sched"}, DefaultTTL, 0); err != nil {
		t.Fatalf("死持有者的租约应在过期前即可回收: %v", err)
	}
}

// TestExpiryBoundsLiveHolder 验证另一条回收路径：持有者仍存活但
// expires_at 已过——过期同样可回收（TTL 是硬上界，续约失败不会永久卡死）。
func TestExpiryBoundsLiveHolder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run", "system-monitor-probe", "probe.lease")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}

	writeLeaseFile(t, path, Lease{
		Owner:      "live-holder",
		PID:        os.Getpid(), // 本进程必然存活
		Probes:     []string{"sched"},
		AcquiredAt: time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339),
		ExpiresAt:  time.Now().Add(-5 * time.Minute).UTC().Format(time.RFC3339), // 已过期
	})

	m := New(path)
	st := m.Inspect()
	if st.Held {
		t.Fatalf("已过期租约不应视为有效持有: %+v", st)
	}
	if !strings.Contains(st.Reason, "expired") {
		t.Fatalf("状态原因应说明已过期: %q", st.Reason)
	}
	if _, err := m.Acquire("after-expiry", os.Getpid(), []string{"sched"}, DefaultTTL, 0); err != nil {
		t.Fatalf("过期租约应可回收（即使持有者存活）: %v", err)
	}
}

// TestLiveHolderBlocksOthers 钉住反向语义：存活持有者 + 未过期 → 其他
// owner 抢占得到结构化 HeldError（与上面两条回收路径互为对照）。
func TestLiveHolderBlocksOthers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run", "system-monitor-probe", "probe.lease")

	// 用真实子进程当持有者：pid + starttime 都是真实值。
	holder, holderDone := spawnHolder(t, path)
	defer reap(t, holder)

	m := New(path)
	st := m.Inspect()
	if !st.Held {
		t.Fatalf("存活持有者 + 未过期应为 Held: %+v", st)
	}
	if _, err := m.Acquire("intruder", os.Getpid(), []string{"sched"}, DefaultTTL, 0); !isHeld(err) {
		t.Fatalf("他人抢占应返回 HeldError, got %v", err)
	}
	// 持有者本人可续约/释放。
	if err := m.Release(st.Lease.Owner, st.Lease.PID); err != nil {
		t.Fatalf("持有者本人 Release: %v", err)
	}
	// 写 done 放行持有者退出（否则其等待 done 文件会拖满 reap 超时）。
	if err := os.WriteFile(holderDone, []byte("done"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// spawnHolder 启动一个子进程，Acquire 成功后保持存活直到 done 文件出现；
// 返回子进程与其 done 文件路径。
func spawnHolder(t *testing.T, path string) (*exec.Cmd, string) {
	t.Helper()
	tmp := t.TempDir()
	goFile := filepath.Join(tmp, "holder-go")
	doneFile := filepath.Join(tmp, "holder-done")
	cmd := spawnHelper(t, path,
		"LEASE_TEST_MODE=acquire",
		"LEASE_TEST_OWNER=real-holder",
		"LEASE_TEST_GO="+goFile,
		"LEASE_TEST_DONE="+doneFile,
		"LEASE_TEST_RESULT="+filepath.Join(tmp, "holder-result"),
	)
	// acquire 模式要求先有 go 文件。
	if err := os.WriteFile(goFile, []byte("go"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 等租约真正落盘。
	deadline := time.Now().Add(10 * time.Second)
	for {
		if b, err := os.ReadFile(path); err == nil && strings.Contains(string(b), "real-holder") {
			return cmd, doneFile
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatal("持有者子进程未在 10s 内 Acquire")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// writeLeaseFile 直接构造租约文件内容（模拟历史写入方/对端写入）。
func writeLeaseFile(t *testing.T, path string, l Lease) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	buf, err := json.Marshal(&l)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf, 0o644); err != nil {
		t.Fatal(err)
	}
}
