package bridge

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// buildHelper 把 testdata/helper（仅标准库）编译成独立二进制：exec 模式
// 测试自包含，不依赖任何预编译产物或外部脚本。
func buildHelper(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "exporter-helper")
	// 测试 cwd = bridge 包目录；helper 在模块根的 testdata/ 下
	src := filepath.Join("..", "testdata", "helper", "main.go")
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("helper source missing: %v", err)
	}
	cmd := exec.Command("go", "build", "-o", bin, src)
	cmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build helper: %v\n%s", err, out)
	}
	return bin
}

// freePort 抓一个临时空闲端口（仅供子进程监听；有竞态但测试可接受）。
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// testGlobals 返回加速测试的全局参数（退避 20ms、健康轮询 20ms）。
func testGlobals() Globals {
	return Globals{
		Concurrency:         4,
		TimeoutSec:          3,
		RestartBackoffMs:    20,
		RestartBackoffMaxMs: 200,
		StopGraceSec:        2,
		HealthTimeoutSec:    5,
		HealthPollMs:        20,
		MaxBodyBytes:        DefaultMaxBodyBytes,
		DefaultMaxSeries:    100,
		MaxBufferedItems:    1000,
	}
}

// waitCond 轮询等待 cond 为真（有界超时）。
func waitCond(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("condition %q not met within %s", what, timeout)
}

// pidAlive 报告 pid 是否仍存在（未回收）。
func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return syscall.Kill(pid, syscall.Signal(0)) == nil
}

func TestSupervisorLifecycleCrashRestartAndReap(t *testing.T) {
	helper := buildHelper(t)
	port := freePort(t)
	metricsFile := filepath.Join(t.TempDir(), "metrics.txt")
	body := "# TYPE demo_metric gauge\ndemo_metric 42\n"
	if err := os.WriteFile(metricsFile, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	g := testGlobals()
	sup := NewSupervisor("helper", &Exec{
		Path: helper,
		Args: []string{
			"-addr", "127.0.0.1:" + itoa(port),
			// 底座强制校验要求显式回环监听声明（黑名单式 + fail-closed）
			"--web.listen-address=127.0.0.1:" + itoa(port),
			"-metrics-file", metricsFile,
		},
	}, port, DefaultScrapePath, &g)

	ctx := context.Background()
	sup.Start(ctx)
	defer sup.Stop()

	waitCond(t, 5*time.Second, "supervisor ready", sup.Ready)
	if sup.PID() <= 0 {
		t.Fatalf("pid not recorded")
	}
	if got := sup.SpawnedTotal(); got != 1 {
		t.Errorf("SpawnedTotal = %d, want 1", got)
	}
	// 健康检查地址返回 /metrics 内容（指标可抓）
	if err := fetchContains(sup.healthURL, "demo_metric"); err != nil {
		t.Errorf("health fetch: %v", err)
	}

	// kill 子进程模拟崩溃 → 观察重启（须等 RestartCount 增长，避免旧子进程
	// 尚未退出时 Ready() 仍为 true 的竞态）
	pid0 := sup.PID()
	if err := syscall.Kill(pid0, syscall.SIGKILL); err != nil {
		t.Fatalf("kill child: %v", err)
	}
	waitCond(t, 5*time.Second, "supervisor ready after crash", func() bool {
		return sup.RestartCount() >= 1 && sup.Ready()
	})
	if sup.RestartCount() < 1 {
		t.Errorf("RestartCount = %d, want >= 1", sup.RestartCount())
	}
	if got := sup.SpawnedTotal(); got != 2 {
		t.Errorf("SpawnedTotal after restart = %d, want 2", got)
	}
	if sup.PID() == pid0 {
		t.Errorf("pid unchanged after restart")
	}
	// 重启后的新子进程仍可抓取
	if err := fetchContains(sup.healthURL, "demo_metric"); err != nil {
		t.Errorf("fetch after restart: %v", err)
	}

	// Stop → 子进程被回收（无残留/僵尸）
	pid1 := sup.PID()
	sup.Stop()
	waitCond(t, 3*time.Second, "child reaped", func() bool { return !pidAlive(pid1) })
}

func TestSupervisorGracefulStop(t *testing.T) {
	helper := buildHelper(t)
	port := freePort(t)
	termFile := filepath.Join(t.TempDir(), "term.txt")
	g := testGlobals()
	sup := NewSupervisor("helper", &Exec{
		Path: helper,
		Args: []string{
			"-addr", "127.0.0.1:" + itoa(port),
			"--web.listen-address=127.0.0.1:" + itoa(port),
			"-term-file", termFile,
		},
	}, port, DefaultScrapePath, &g)

	sup.Start(context.Background())
	defer sup.Stop()
	waitCond(t, 5*time.Second, "ready", sup.Ready)

	pid := sup.PID()
	sup.Stop()
	waitCond(t, 3*time.Second, "child reaped", func() bool { return !pidAlive(pid) })
	// SIGTERM 送达（helper 写下优雅退出标记），而不是 SIGKILL 硬杀
	raw, err := os.ReadFile(termFile)
	if err != nil || string(raw) != "graceful" {
		t.Errorf("term marker = %q err %v, want \"graceful\"", raw, err)
	}
	if _, perm := sup.Permanent(); perm {
		t.Errorf("graceful stop must not mark permanent unsupported")
	}
}

func TestSupervisorMissingBinaryPermanentUnsupported(t *testing.T) {
	g := testGlobals()
	sup := NewSupervisor("ghost", &Exec{
		Path: filepath.Join(t.TempDir(), "no-such-binary"),
		Args: []string{"--web.listen-address=127.0.0.1:9999"},
	}, 9999, DefaultScrapePath, &g)

	sup.Start(context.Background())
	defer sup.Stop()
	waitCond(t, 2*time.Second, "permanent unsupported", func() bool {
		_, ok := sup.Permanent()
		return ok
	})
	reason, _ := sup.Permanent()
	if reason.Code != ReasonExecStartFailed {
		t.Errorf("reason = %s, want %s", reason.Code, ReasonExecStartFailed)
	}
	// 不空转：二进制缺失不产生任何子进程、不重试
	if got := sup.SpawnedTotal(); got != 0 {
		t.Errorf("SpawnedTotal = %d, want 0 (missing binary must not spawn)", got)
	}
	if got := sup.RestartCount(); got != 0 {
		t.Errorf("RestartCount = %d, want 0", got)
	}
	time.Sleep(150 * time.Millisecond) // 再观察一段，确认没有重试风暴
	if got := sup.SpawnedTotal(); got != 0 {
		t.Errorf("SpawnedTotal after idle = %d, want 0 (no retry storm)", got)
	}
}

func TestSupervisorRejectsNonLoopbackArgs(t *testing.T) {
	helper := buildHelper(t)
	port := freePort(t)
	g := testGlobals()
	// 显式绑定 0.0.0.0：黑名单式校验直接拒绝，绝不 spawn
	sup := NewSupervisor("wild", &Exec{
		Path: helper,
		Args: []string{"-addr", "0.0.0.0:" + itoa(port), "--web.listen-address=0.0.0.0:" + itoa(port)},
	}, port, DefaultScrapePath, &g)

	sup.Start(context.Background())
	defer sup.Stop()
	waitCond(t, 2*time.Second, "permanent unsupported", func() bool {
		_, ok := sup.Permanent()
		return ok
	})
	reason, _ := sup.Permanent()
	if reason.Code != ReasonListenNotLoopback {
		t.Errorf("reason = %s, want %s", reason.Code, ReasonListenNotLoopback)
	}
	if got := sup.SpawnedTotal(); got != 0 {
		t.Errorf("SpawnedTotal = %d, want 0 (non-loopback bind must be rejected pre-spawn)", got)
	}
}

func TestSupervisorRejectsMissingListenFlag(t *testing.T) {
	helper := buildHelper(t)
	port := freePort(t)
	g := testGlobals()
	// 没有任何 --web.listen-address：无法证明回环绑定，fail-closed 拒绝
	sup := NewSupervisor("silent", &Exec{
		Path: helper,
		Args: []string{"-addr", "127.0.0.1:" + itoa(port)},
	}, port, DefaultScrapePath, &g)

	sup.Start(context.Background())
	defer sup.Stop()
	waitCond(t, 2*time.Second, "permanent unsupported", func() bool {
		_, ok := sup.Permanent()
		return ok
	})
	reason, _ := sup.Permanent()
	if reason.Code != ReasonListenUnverifiable {
		t.Errorf("reason = %s, want %s", reason.Code, ReasonListenUnverifiable)
	}
	if got := sup.SpawnedTotal(); got != 0 {
		t.Errorf("SpawnedTotal = %d, want 0", got)
	}
}

// fetchContains 简单 GET 并断言 body 含子串（目标必为回环）。
func fetchContains(url, want string) error {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), want) {
		return fmt.Errorf("body lacks %q: %.200s", want, body)
	}
	return nil
}

func itoa(i int) string {
	return strconv.Itoa(i)
}
