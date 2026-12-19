// terminal_poll_test.go 终端轮询节流的回归（#115）：自适应空闲间隔切换、
// 长轮询 wait_ms 与退化、429 指数退避、客户端限速器排队、心跳 terminal_enabled。
package httpreport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// TestTerminalNextDelayAdaptive 校验 nextDelay 的基线选择：
// 上一轮无会话 → 空闲间隔；有会话 → 快间隔；idleInterval=0 → 始终快间隔
// （自适应关闭，与历史行为一致）。抖动边界 ±15%。
func TestTerminalNextDelayAdaptive(t *testing.T) {
	fast := 300 * time.Millisecond
	w := newTerminalWorker(nil, func() uint64 { return 7 }, fast, logx.Nop())

	// 自适应关闭：idleInterval=0 时无论会话与否都按快间隔。
	w.lastSessions = 0
	if d := w.nextDelay(); d < fast*85/100 || d > fast*115/100 {
		t.Fatalf("adaptive off idle delay = %v, want [%v,%v]", d, fast*85/100, fast*115/100)
	}
	w.lastSessions = 3
	if d := w.nextDelay(); d < fast*85/100 || d > fast*115/100 {
		t.Fatalf("adaptive off active delay = %v, want [%v,%v]", d, fast*85/100, fast*115/100)
	}

	// 自适应开启：无会话走空闲间隔，有会话立刻切回快间隔。
	idle := 2 * time.Second
	w.setPollOptions(idle, false)
	w.lastSessions = 0
	if d := w.nextDelay(); d < idle*85/100 || d > idle*115/100 {
		t.Fatalf("idle delay = %v, want [%v,%v]", d, idle*85/100, idle*115/100)
	}
	w.lastSessions = 1
	if d := w.nextDelay(); d < fast*85/100 || d > fast*115/100 {
		t.Fatalf("active delay = %v, want [%v,%v]", d, fast*85/100, fast*115/100)
	}
}

// TestTerminalNextDelayLongPoll 长轮询被服务端真实 hold 时立即续接下一轮；
// 响应立刻返回（服务端不支持）时退化为自适应短轮询节奏。
func TestTerminalNextDelayLongPoll(t *testing.T) {
	fast := 300 * time.Millisecond
	idle := 2 * time.Second
	w := newTerminalWorker(nil, func() uint64 { return 7 }, fast, logx.Nop())
	w.setPollOptions(idle, true)

	// 服务端 hold 满 wait_ms：立即续接（仅受抖动下限约束）。
	w.lastPollElapsed = w.longPollWait * 3 / 4
	if d := w.nextDelay(); d != minTerminalPollInterval {
		t.Fatalf("held long-poll delay = %v, want %v", d, minTerminalPollInterval)
	}
	// 服务端忽略 wait_ms 立即返回：按短轮询自适应节奏（无会话 → 空闲间隔）。
	w.lastPollElapsed = 20 * time.Millisecond
	w.lastSessions = 0
	if d := w.nextDelay(); d < idle*85/100 || d > idle*115/100 {
		t.Fatalf("degraded long-poll idle delay = %v, want idle pace", d)
	}
}

// TestTerminalNextDelayBackoffJitter 429 退避叠加抖动后并入下一轮等待。
func TestTerminalNextDelayBackoffJitter(t *testing.T) {
	fast := 300 * time.Millisecond
	w := newTerminalWorker(nil, func() uint64 { return 7 }, fast, logx.Nop())
	w.backoff.Store(int64(terminalBackoffInit))
	for i := 0; i < 20; i++ {
		d := w.nextDelay()
		// [jitter(fast), jitter(fast)+backoff] 区间内（抖动逐 tick 重掷）。
		if d < fast*85/100 || d > fast*115/100+terminalBackoffInit {
			t.Fatalf("delay with backoff = %v, out of range", d)
		}
	}
}

// TestTerminalRateLimiterQueues 令牌桶突发放行、超出后排队等待（不丢弃）。
func TestTerminalRateLimiterQueues(t *testing.T) {
	l := newTerminalRateLimiter(terminalRateLimitRPS, terminalRateLimitBurst)
	if l == nil {
		t.Fatal("nil limiter")
	}
	start := time.Now()
	for i := 0; i < terminalRateLimitBurst; i++ {
		if err := l.wait(context.Background()); err != nil {
			t.Fatalf("wait: %v", err)
		}
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("burst should be immediate, took %v", elapsed)
	}
	// 突发耗尽：第 7 个令牌须等待补桶（6/s → 约 167ms）。
	start = time.Now()
	if err := l.wait(context.Background()); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Fatalf("queued wait too short: %v", elapsed)
	}
	// ctx 取消要立即返回错误，不被排队拖住。
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.wait(ctx); err == nil {
		t.Fatal("canceled ctx should abort the queue wait")
	}
	if l := newTerminalRateLimiter(0, 0); l != nil {
		t.Fatal("non-positive rate/burst should disable the limiter")
	}
}

// TestTerminal429BackoffAndRecovery 收到 429 后退避建立；一次成功后退避清零、
// 恢复快节奏（验收：429 退避）。退避时长本身已在 TestTerminalNextDelayBackoffJitter
// 单测覆盖，这里断言状态翻转（原子读，与 loop goroutine 无竞争）。
func TestTerminal429BackoffAndRecovery(t *testing.T) {
	var mu sync.Mutex
	var polls []time.Time
	return429 := true
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/terminal-work", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		polls = append(polls, time.Now())
		bad := return429
		return429 = false
		mu.Unlock()
		if bad {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"code":429,"message":"rate limited"}`))
			return
		}
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"sessions":[],"inputs":[]}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	worker := newTerminalWorker(client, func() uint64 { return 7 }, 30*time.Millisecond, logx.Nop())
	worker.limiter = nil // 测试里关掉限速器，只考察退避节奏
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { worker.loop(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	// 第 1 次轮询命中 429：退避建立（服务端 envelope message 不含状态码文本，
	// 验证结构化 httpStatusError 识别路径）。
	ok := false
	for i := 0; i < 100 && !ok; i++ {
		mu.Lock()
		n := len(polls)
		mu.Unlock()
		ok = n >= 1 && worker.backoff.Load() == int64(terminalBackoffInit)
		time.Sleep(10 * time.Millisecond)
	}
	if !ok {
		t.Fatalf("backoff not armed after 429 (polls=%d, backoff=%v)", len(polls), worker.backoff.Load())
	}
	// 第 2 次轮询成功：退避清零并继续快节奏轮询（不再卡死在退避上）。
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(polls)
		mu.Unlock()
		if n >= 3 && worker.backoff.Load() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(polls) < 3 || worker.backoff.Load() != 0 {
		t.Fatalf("recovery failed: polls=%d backoff=%v", len(polls), worker.backoff.Load())
	}
	if gap := polls[len(polls)-1].Sub(polls[len(polls)-2]); gap > time.Second {
		t.Fatalf("poll gap after recovery = %v, want fast pace", gap)
	}
}

// TestTerminalLongPollWaitMsParam 长轮询开启时 terminal-work 携带
// wait_ms=20000；关闭时请求串与现状一致（不带 wait_ms）。
func TestTerminalLongPollWaitMsParam(t *testing.T) {
	var mu sync.Mutex
	var waitParams []string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/terminal-work", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		waitParams = append(waitParams, r.URL.Query().Get("wait_ms"))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"sessions":[],"inputs":[]}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	worker := newTerminalWorker(client, func() uint64 { return 7 }, 30*time.Millisecond, logx.Nop())
	worker.limiter = nil

	// 关闭长轮询（缺省）：不带 wait_ms。
	if _, err := worker.client.TerminalWork(context.Background(), 7, terminalWorkLimit, 0); err != nil {
		t.Fatalf("short poll: %v", err)
	}
	// 开启长轮询：wait_ms=20000 且走专用长超时客户端。
	worker.setPollOptions(0, true)
	if _, err := worker.client.TerminalWork(context.Background(), 7, terminalWorkLimit,
		int(worker.longPollWait/time.Millisecond)); err != nil {
		t.Fatalf("long poll: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(waitParams) != 2 || waitParams[0] != "" || waitParams[1] != "20000" {
		t.Fatalf("wait_ms params = %v, want [\"\", \"20000\"]", waitParams)
	}
}

// TestTerminalIdleIntervalSwitchesOnSession 端到端：空闲期间按空闲间隔轮询，
// 会话出现后立刻切回快间隔（验收：自适应切换）。
func TestTerminalIdleIntervalSwitchesOnSession(t *testing.T) {
	var mu sync.Mutex
	var polls []time.Time
	sessions := []uint64{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/terminal-work", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		polls = append(polls, time.Now())
		resp := map[string]any{"sessions": sessions, "inputs": []map[string]any{}}
		mu.Unlock()
		data, _ := json.Marshal(map[string]any{"code": 0, "message": "success", "data": resp})
		_, _ = w.Write(data)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	const fast = 30 * time.Millisecond
	const idle = 300 * time.Millisecond
	worker := newTerminalWorker(client, func() uint64 { return 7 }, fast, logx.Nop())
	worker.setPollOptions(idle, false)
	worker.limiter = nil
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { worker.loop(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	// 空闲窗口 ≥3 次轮询，验证间隔落在空闲档（≥ idle*85% 允许抖动下限）。
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(polls)
		mu.Unlock()
		if n >= 4 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if len(polls) < 4 {
		t.Fatalf("expected >=4 idle polls, got %d", len(polls))
	}
	idleGap := polls[len(polls)-1].Sub(polls[len(polls)-2])
	before := len(polls)
	// 会话出现：下一次轮询应立刻切回快间隔。
	sessions = []uint64{7}
	mu.Unlock()

	fastSeen := false
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(polls)
		var gap time.Duration
		if n > before {
			gap = polls[n-1].Sub(polls[n-2])
		}
		mu.Unlock()
		if n > before && gap < idle {
			fastSeen = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !fastSeen {
		t.Fatalf("poll did not switch to fast interval after session appeared (last idle gap %v)", idleGap)
	}
	if idleGap < idle*85/100 {
		t.Fatalf("idle gap = %v, want >= %v", idleGap, idle*85/100)
	}
}

// TestHeartbeatCarriesTerminalEnabled enable_terminal 的实际生效状态随心跳
// 上报（terminal_enabled，manage-service#96 消费）。
func TestHeartbeatCarriesTerminalEnabled(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/42/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		bodies = append(bodies, body)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"code":0,"data":null}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Heartbeat(context.Background(), 42, "v"); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	client.SetTerminalEnabled(true)
	if err := client.Heartbeat(context.Background(), 42, "v"); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	client.SetTerminalEnabled(false)
	if err := client.Heartbeat(context.Background(), 42, "v"); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 3 {
		t.Fatalf("expected 3 heartbeats, got %d", len(bodies))
	}
	if bodies[0]["terminal_enabled"] != false {
		t.Fatalf("default terminal_enabled = %v, want false", bodies[0]["terminal_enabled"])
	}
	if bodies[1]["terminal_enabled"] != true {
		t.Fatalf("terminal_enabled after enable = %v, want true", bodies[1]["terminal_enabled"])
	}
	if bodies[2]["terminal_enabled"] != false {
		t.Fatalf("terminal_enabled after disable = %v, want false", bodies[2]["terminal_enabled"])
	}
}
