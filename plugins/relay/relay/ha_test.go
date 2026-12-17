package relay_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
	"github.com/tuxbuddy/manage-agent/plugins/relay/relay"
)

// ---- 可重启 TCP 代理：模拟主链路路径故障（只断开主链路，不影响备链路/父节点）----

type testTCPProxy struct {
	target string

	mu     sync.Mutex
	ln     net.Listener
	addr   string
	conns  map[net.Conn]bool
	closed bool
}

func newTestTCPProxy(t *testing.T, target string) *testTCPProxy {
	t.Helper()
	p := &testTCPProxy{target: target, conns: map[net.Conn]bool{}}
	if err := p.start("127.0.0.1:0"); err != nil {
		t.Fatalf("start tcp proxy: %v", err)
	}
	t.Cleanup(p.stop)
	return p
}

func (p *testTCPProxy) start(listenAddr string) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.ln = ln
	p.addr = ln.Addr().String()
	p.closed = false
	p.mu.Unlock()
	go p.acceptLoop(ln)
	return nil
}

func (p *testTCPProxy) restart() error {
	p.mu.Lock()
	addr := p.addr
	p.mu.Unlock()
	return p.start(addr)
}

func (p *testTCPProxy) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go p.handle(conn)
	}
}

func (p *testTCPProxy) handle(client net.Conn) {
	upstream, err := net.DialTimeout("tcp", p.target, time.Second)
	if err != nil {
		_ = client.Close()
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = client.Close()
		_ = upstream.Close()
		return
	}
	p.conns[client] = true
	p.conns[upstream] = true
	p.mu.Unlock()
	go func() {
		_, _ = io.Copy(upstream, client)
		_ = upstream.Close()
		_ = client.Close()
	}()
	_, _ = io.Copy(client, upstream)
	_ = client.Close()
	_ = upstream.Close()
}

func (p *testTCPProxy) stop() {
	p.mu.Lock()
	p.closed = true
	if p.ln != nil {
		_ = p.ln.Close()
		p.ln = nil
	}
	conns := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		conns = append(conns, c)
	}
	p.conns = map[net.Conn]bool{}
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// ---- 日志捕获（断言切换事件结构化字段）----

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func startNodeWithLog(t *testing.T, cfg config.Config, out io.Writer) *runningNode {
	t.Helper()
	log := slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelInfo}))
	node, err := relay.New(cfg, log)
	if err != nil {
		t.Fatalf("relay.New(%s): %v", cfg.NodeID, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := node.Run(ctx); err != nil {
			t.Errorf("node %s Run: %v", cfg.NodeID, err)
		}
	}()
	rn := &runningNode{node: node, cancel: cancel, done: done}
	t.Cleanup(func() { rn.stop() })
	return rn
}

// ---- HA 双上游 fixture：B 主链路经 TCP 代理 dial A，备链路直连 A ----

type haFixture struct {
	a, b    *runningNode
	proxy   *testTCPProxy
	addrA   string
	ingress string
	logBuf  *syncBuffer
}

func newHAFixture(t *testing.T, failback bool) *haFixture {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "ok:%s", r.URL.Path)
	}))
	t.Cleanup(backend.Close)
	httpAddr := strings.TrimPrefix(backend.URL, "http://")
	addrA := freeAddr(t)
	ingress := freeAddr(t)
	limits := config.Limits{MaxStreams: 64, HopLimit: 16, OpenTimeoutMs: 2000}
	cfgA := config.Config{
		Enabled: true, NodeID: "/a", Listen: addrA, Limits: limits,
		HA:      config.HAConfig{Enabled: true},
		Ingress: []config.Ingress{{Listen: ingress, Target: "/a/b", Service: "http"}},
	}
	proxy := newTestTCPProxy(t, addrA)
	cfgB := config.Config{
		Enabled: true, NodeID: "/a/b", Limits: limits,
		HA: config.HAConfig{Enabled: true, Failback: failback},
		Links: []config.Link{
			{PeerID: "/a", Addr: proxy.addr, Dial: config.DialSelf, Priority: 0},
			{PeerID: "/a", Addr: addrA, Dial: config.DialSelf, Priority: 1},
		},
		Expose: []config.Expose{{Name: "http", Addr: httpAddr}},
	}
	logBuf := &syncBuffer{}
	a := startNodeWithLog(t, cfgA, logBuf)
	b := startNodeWithLog(t, cfgB, logBuf)
	fx := &haFixture{a: a, b: b, proxy: proxy, addrA: addrA, ingress: ingress, logBuf: logBuf}
	deadline := time.Now().Add(5 * time.Second)
	for {
		sa, sb := fx.a.node.Stats(), fx.b.node.Stats()
		if sa.Children == 1 && sa.ChildSessions == 2 &&
			sb.HasParent && sb.ParentSessions == 2 && sb.ActiveUplinkPriority == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("HA sessions not ready: A=%+v B=%+v logs=\n%s", sa, sb, logBuf.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitFor(t, 5*time.Second, "HA ingress http", func() bool {
		code, body, err := httpGetBody(t, "http://"+fx.ingress+"/ready")
		return err == nil && code == 200 && body == "ok:/ready"
	})
	return fx
}

func probeHTTPSuccess(addr, want string, timeout time.Duration) bool {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get("http://" + addr + want)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return err == nil && resp.StatusCode == 200 && string(body) == "ok:"+want
}

// TestHADualUplinkFailoverAndNoFailback：主链路断开后备链路 <1s 接管；活跃流明确报错；
// 默认 failback=false 主链路恢复不自动回切、不产生双父路由/重复子会话。
func TestHADualUplinkFailoverAndNoFailback(t *testing.T) {
	fx := newHAFixture(t, false)
	baseA, baseB := fx.a.node.Stats().Failovers, fx.b.node.Stats().Failovers

	// 在 active 主链路（经代理）上建立一条活跃流。
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	active, err := fx.a.node.Dial(ctx, "/a/b", "http")
	if err != nil {
		t.Fatalf("Dial active stream: %v", err)
	}
	defer active.Close()
	if _, err := active.Write([]byte("GET /hold HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatalf("write active stream: %v", err)
	}
	_ = active.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	if _, err := active.Read(buf); err != nil {
		t.Fatalf("read active stream before failover: %v", err)
	}

	// 断主链路（关闭代理及其上 TCP 连接）。
	stopAt := time.Now()
	fx.proxy.stop()

	// 活跃流明确报错（不允许静默挂起）。
	streamErrDeadline := stopAt.Add(time.Second)
	for {
		_ = active.SetReadDeadline(streamErrDeadline)
		if _, err := active.Read(buf); err != nil {
			break
		}
		if time.Now().After(streamErrDeadline) {
			t.Fatal("active stream did not fail within 1s after primary link down")
		}
	}

	// 新请求在 <1s 内由备链路接管成功。
	deadline := stopAt.Add(time.Second)
	for {
		if probeHTTPSuccess(fx.ingress, "/after-failover", 300*time.Millisecond) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("new request did not succeed via backup within 1s (elapsed=%s)", time.Since(stopAt))
		}
		time.Sleep(10 * time.Millisecond)
	}
	waitFor(t, time.Second, "backup promoted active", func() bool {
		sa, sb := fx.a.node.Stats(), fx.b.node.Stats()
		return sa.Children == 1 && sa.ChildSessions == 1 && sa.Failovers > baseA &&
			sb.HasParent && sb.ParentSessions == 1 && sb.ActiveUplinkPriority == 1 && sb.Failovers > baseB
	})
	logs := fx.logBuf.String()
	if !strings.Contains(logs, "relay session failover") || !strings.Contains(logs, "to_priority=1") ||
		!strings.Contains(logs, "to_addr="+fx.addrA) {
		t.Fatalf("failover structured log missing active link fields:\n%s", logs)
	}

	// 恢复主链路：failback=false 时主链路只作为 standby，不自动回切、不产生重复路由。
	beforeFailA, beforeFailB := fx.a.node.Stats().Failovers, fx.b.node.Stats().Failovers
	if err := fx.proxy.restart(); err != nil {
		t.Fatalf("restart proxy: %v", err)
	}
	waitFor(t, 8*time.Second, "primary standby reconnected", func() bool {
		sa, sb := fx.a.node.Stats(), fx.b.node.Stats()
		return sa.ChildSessions == 2 && sb.ParentSessions == 2
	})
	time.Sleep(300 * time.Millisecond)
	sa, sb := fx.a.node.Stats(), fx.b.node.Stats()
	if sa.Children != 1 || sb.ActiveUplinkPriority != 1 {
		t.Fatalf("failback=false unexpected auto switch: A=%+v B=%+v", sa, sb)
	}
	if sa.Failovers != beforeFailA || sb.Failovers != beforeFailB {
		t.Fatalf("failback=false failover counter changed: A %d->%d B %d->%d",
			beforeFailA, sa.Failovers, beforeFailB, sb.Failovers)
	}
	if !probeHTTPSuccess(fx.ingress, "/after-primary-standby", time.Second) {
		t.Fatal("request after primary recovered (no failback) failed")
	}
}

// TestHADualUplinkFailbackConfigurable：failback=true 时主链路恢复后自动回切 active 到 priority 0。
func TestHADualUplinkFailbackConfigurable(t *testing.T) {
	fx := newHAFixture(t, true)
	fx.proxy.stop()
	waitFor(t, 2*time.Second, "failover to backup", func() bool {
		sb := fx.b.node.Stats()
		return sb.ActiveUplinkPriority == 1 && fx.a.node.Stats().Children == 1
	})
	if !probeHTTPSuccess(fx.ingress, "/on-backup", time.Second) {
		t.Fatal("backup path request failed")
	}
	beforeA, beforeB := fx.a.node.Stats().Failovers, fx.b.node.Stats().Failovers
	if err := fx.proxy.restart(); err != nil {
		t.Fatalf("restart proxy: %v", err)
	}
	fbDeadline := time.Now().Add(8 * time.Second)
	for {
		sa, sb := fx.a.node.Stats(), fx.b.node.Stats()
		if sa.ChildSessions == 2 && sb.ParentSessions == 2 &&
			sb.ActiveUplinkPriority == 0 && sb.Failovers > beforeB && sa.Failovers > beforeA {
			break
		}
		if time.Now().After(fbDeadline) {
			t.Fatalf("failback not reached: A=%+v B=%+v logs=\n%s", sa, sb, fx.logBuf.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	sa := fx.a.node.Stats()
	if sa.Children != 1 {
		t.Fatalf("after failback active child count = %d, want 1", sa.Children)
	}
	if !probeHTTPSuccess(fx.ingress, "/after-failback", time.Second) {
		t.Fatal("request after failback failed")
	}
	logs := fx.logBuf.String()
	if !strings.Contains(logs, "reason=failback") || !strings.Contains(logs, "to_priority=0") {
		t.Fatalf("failback structured log missing fields:\n%s", logs)
	}
}

// TestHAPrimaryReadyDoesNotCountFailover：初始备份先连、主链路后到只算 primary_ready
// （日志 relay session primary selected），不计入 failovers_total；之后主链路断开才计 1 次 failover。
func TestHAPrimaryReadyDoesNotCountFailover(t *testing.T) {
	addrA := freeAddr(t)
	proxyAddr := freeAddr(t)
	ingress := freeAddr(t)
	limits := config.Limits{MaxStreams: 32, HopLimit: 16, OpenTimeoutMs: 2000}
	cfgA := config.Config{
		Enabled: true, NodeID: "/ha", Listen: addrA, Limits: limits,
		HA:      config.HAConfig{Enabled: true},
		Ingress: []config.Ingress{{Listen: ingress, Target: "/ha/b", Service: "http"}},
	}
	cfgB := config.Config{
		Enabled: true, NodeID: "/ha/b", Limits: limits,
		HA: config.HAConfig{Enabled: true},
		Links: []config.Link{
			{PeerID: "/ha", Addr: proxyAddr, Dial: config.DialSelf, Priority: 0},
			{PeerID: "/ha", Addr: addrA, Dial: config.DialSelf, Priority: 1},
		},
	}
	logBuf := &syncBuffer{}
	a := startNodeWithLog(t, cfgA, logBuf)
	b := startNodeWithLog(t, cfgB, logBuf)
	// 主链路（代理端口）尚未监听：备份优先成为 active，不应计 failover。
	waitFor(t, 5*time.Second, "backup becomes initial active", func() bool {
		sa, sb := a.node.Stats(), b.node.Stats()
		return sa.Children == 1 && sb.HasParent && sb.ActiveUplinkPriority == 1 &&
			sa.Failovers == 0 && sb.Failovers == 0
	})
	proxy := &testTCPProxy{target: addrA, conns: map[net.Conn]bool{}}
	t.Cleanup(proxy.stop)
	if err := proxy.start(proxyAddr); err != nil {
		t.Fatalf("start primary proxy: %v", err)
	}
	waitFor(t, 5*time.Second, "primary ready becomes active", func() bool {
		sa, sb := a.node.Stats(), b.node.Stats()
		return sb.ActiveUplinkPriority == 0 && a.node.Stats().Children == 1 &&
			sa.Failovers == 0 && sb.Failovers == 0
	})
	time.Sleep(150 * time.Millisecond)
	if sa, sb := a.node.Stats(), b.node.Stats(); sa.Failovers != 0 || sb.Failovers != 0 {
		t.Fatalf("primary_ready must not increment failovers: A=%d B=%d", sa.Failovers, sb.Failovers)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "relay session primary selected") || !strings.Contains(logs, "reason=primary_ready") {
		t.Fatalf("primary_ready log missing:\n%s", logs)
	}
	if strings.Contains(logs, "relay session failover") {
		t.Fatalf("primary_ready unexpectedly logged as failover:\n%s", logs)
	}
	// 主链路断开：这次才是真正 failover，计数 +1。
	proxy.stop()
	waitFor(t, 2*time.Second, "real failover counted once", func() bool {
		sa, sb := a.node.Stats(), b.node.Stats()
		return sb.ActiveUplinkPriority == 1 && sa.Failovers == 1 && sb.Failovers == 1
	})
	if !strings.Contains(logBuf.String(), "relay session failover") {
		t.Fatal("real failover log missing")
	}
}

// TestNonHAActiveUplinkPriorityMinusOne：未开启 HA 时 active_uplink_priority 固定为 -1（与文档/指标口径一致）。
func TestNonHAActiveUplinkPriorityMinusOne(t *testing.T) {
	addrA := freeAddr(t)
	ingress := freeAddr(t)
	limits := config.Limits{MaxStreams: 16, HopLimit: 16, OpenTimeoutMs: 2000}
	cfgA := config.Config{
		Enabled: true, NodeID: "/nha", Listen: addrA, Limits: limits,
		Ingress: []config.Ingress{{Listen: ingress, Target: "/nha/b", Service: "http"}},
	}
	cfgB := config.Config{
		Enabled: true, NodeID: "/nha/b", Limits: limits,
		Links: []config.Link{{PeerID: "/nha", Addr: addrA, Dial: config.DialSelf}},
	}
	a := startNode(t, cfgA)
	b := startNode(t, cfgB)
	waitFor(t, 5*time.Second, "non-HA link ready", func() bool {
		return a.node.Stats().Children == 1 && b.node.Stats().HasParent
	})
	if got := b.node.Stats().ActiveUplinkPriority; got != -1 {
		t.Fatalf("non-HA ActiveUplinkPriority = %d, want -1", got)
	}
	if got := b.node.Stats().ActiveUplinkAddr; got != "" {
		t.Fatalf("non-HA ActiveUplinkAddr = %q, want empty", got)
	}
	if got := a.node.Stats().ActiveUplinkPriority; got != -1 {
		t.Fatalf("root ActiveUplinkPriority = %d, want -1", got)
	}
}

// TestHABothLinksDownBoundedReconnect：两链路都断后明确 no_route，重连退避无风暴。
func TestHABothLinksDownBoundedReconnect(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "ok:%s", r.URL.Path)
	}))
	t.Cleanup(backend.Close)
	httpAddr := strings.TrimPrefix(backend.URL, "http://")
	addrA := freeAddr(t)
	ingress := freeAddr(t)
	limits := config.Limits{MaxStreams: 32, HopLimit: 16, OpenTimeoutMs: 1000}
	cfgA := config.Config{
		Enabled: true, NodeID: "/a", Listen: addrA, Limits: limits,
		HA:      config.HAConfig{Enabled: true},
		Ingress: []config.Ingress{{Listen: ingress, Target: "/a/b", Service: "http"}},
	}
	p1 := newTestTCPProxy(t, addrA)
	p2 := newTestTCPProxy(t, addrA)
	cfgB := config.Config{
		Enabled: true, NodeID: "/a/b", Limits: limits,
		HA: config.HAConfig{Enabled: true},
		Links: []config.Link{
			{PeerID: "/a", Addr: p1.addr, Dial: config.DialSelf, Priority: 0},
			{PeerID: "/a", Addr: p2.addr, Dial: config.DialSelf, Priority: 1},
		},
		Expose: []config.Expose{{Name: "http", Addr: httpAddr}},
	}
	a := startNode(t, cfgA)
	b := startNode(t, cfgB)
	waitFor(t, 5*time.Second, "both HA links up", func() bool {
		return a.node.Stats().ChildSessions == 2 && b.node.Stats().ParentSessions == 2
	})
	p1.stop()
	p2.stop()
	waitFor(t, 3*time.Second, "all routes removed", func() bool {
		return a.node.Stats().Children == 0 && !b.node.Stats().HasParent
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := a.node.Dial(ctx, "/a/b", "http"); relay.CodeOf(err) != relay.ErrCodeNoRoute {
		t.Fatalf("Dial with all links down code = %q (err=%v), want no_route", relay.CodeOf(err), err)
	}
	if probeHTTPSuccess(ingress, "/down", 300*time.Millisecond) {
		t.Fatal("ingress request unexpectedly succeeded with all links down")
	}
	before := b.node.Stats().Reconnects
	time.Sleep(2 * time.Second)
	delta := b.node.Stats().Reconnects - before
	if delta > 8 {
		t.Fatalf("reconnect attempts in 2s = %d, looks like a reconnect storm", delta)
	}
}

// TestMultipleIngressListeners：同一入口节点多条 ingress（多 listen）同时工作且互不干扰。
func TestMultipleIngressListeners(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "ok:%s", r.URL.Path)
	}))
	t.Cleanup(backend.Close)
	httpAddr := strings.TrimPrefix(backend.URL, "http://")
	addrA := freeAddr(t)
	ing1, ing2 := freeAddr(t), freeAddr(t)
	limits := config.Limits{MaxStreams: 32, HopLimit: 16, OpenTimeoutMs: 2000}
	cfgA := config.Config{
		Enabled: true, NodeID: "/a", Listen: addrA, Limits: limits,
		Ingress: []config.Ingress{
			{Listen: ing1, Target: "/a/b", Service: "http"},
			{Listen: ing2, Target: "/a/b", Service: "http"},
		},
	}
	cfgB := config.Config{
		Enabled: true, NodeID: "/a/b", Limits: limits,
		Links:  []config.Link{{PeerID: "/a", Addr: addrA, Dial: config.DialSelf}},
		Expose: []config.Expose{{Name: "http", Addr: httpAddr}},
	}
	a := startNode(t, cfgA)
	startNode(t, cfgB)
	waitFor(t, 5*time.Second, "single link ready", func() bool {
		return a.node.Stats().Children == 1
	})
	for _, ing := range []string{ing1, ing2} {
		addr := ing
		waitFor(t, 3*time.Second, "ingress http "+addr, func() bool {
			code, body, err := httpGetBody(t, "http://"+addr+"/multi")
			return err == nil && code == 200 && body == "ok:/multi"
		})
	}
}
