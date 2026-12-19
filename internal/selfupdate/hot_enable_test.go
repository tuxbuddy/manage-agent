// hot_enable_test.go 热启用回归（#121）：disabled 启动不再退出，热推送
// enabled=true 后一个检查周期内进入轮询；true→false→true 多次翻转
// 不产生重复循环。
package selfupdate

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"
)

// loopStacks 统计当前存活的自更新循环 goroutine 数：goroutine 栈以空行分隔，
// 单个循环 goroutine 的栈可能同时含 Run/pollLoop/idleLoop 多层帧，须按块计数。
func loopStacks() int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	count := 0
	for _, block := range strings.Split(string(buf[:n]), "\n\n") {
		if strings.Contains(block, "selfupdate.(*Loop).") {
			count++
		}
	}
	return count
}

// waitForCond 轮询条件直到成立或超时。
func waitForCond(t *testing.T, d time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond()
}

// TestLoop_HotEnableStartsPolling disabled 启动 → SetEnabled(true) →
// 一个轮询周期内 RunOnce 被调用（journal 出现 noop 轮事件）；true→false 停
// 轮询；再次 true 恢复轮询且全程只有一个循环 goroutine。
func TestLoop_HotEnableStartsPolling(t *testing.T) {
	f := newLoopFixture(t, "0.3.0", "valid")
	cfg := f.loopConfig(t, "0.3.0", nil)
	cfg.Enabled = false
	cfg.PollInterval = 20 * time.Millisecond
	cfg.Jitter = 0
	settings := NewSettings(false, "stable", cfg.PollInterval, "")
	cfg.Settings = settings
	l := NewLoop(cfg, nil)
	l.idleCheckInterval = 20 * time.Millisecond // 缺省 5 分钟，测试压短

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		l.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	// disabled 启动：空转检查期不执行任何轮询。
	time.Sleep(300 * time.Millisecond)
	if events := journalEvents(t, f.dir); len(events) != 0 {
		t.Fatalf("disabled loop should not poll, got %d journal events", len(events))
	}

	// 热启用：一个检查周期（+轮询周期）内 RunOnce 被调用。
	settings.SetEnabled(true)
	if !waitForCond(t, 2*time.Second, func() bool {
		return len(journalEvents(t, f.dir)) > 0
	}) {
		t.Fatal("hot enable did not start polling (no journal events)")
	}

	// 热关闭：在途的一轮允许跑完（RunOnce 开关快照在轮次开始时取），
	// 静默后轮询必须停止——journal 事件数不再增长。
	settings.SetEnabled(false)
	time.Sleep(300 * time.Millisecond)
	mark := len(journalEvents(t, f.dir))
	time.Sleep(400 * time.Millisecond)
	if got := len(journalEvents(t, f.dir)); got != mark {
		t.Fatalf("polling should stop after hot disable, events %d -> %d", mark, got)
	}

	// 再次热启用：轮询恢复，且只有一个循环 goroutine（无重复循环）。
	settings.SetEnabled(true)
	if !waitForCond(t, 2*time.Second, func() bool {
		return len(journalEvents(t, f.dir)) > mark
	}) {
		t.Fatal("second hot enable did not resume polling")
	}
	if !waitForCond(t, 1*time.Second, func() bool { return loopStacks() == 1 }) {
		t.Fatalf("expected exactly 1 loop goroutine, saw %d", loopStacks())
	}
}
