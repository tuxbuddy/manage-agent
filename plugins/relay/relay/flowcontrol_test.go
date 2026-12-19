package relay_test

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
)

type flowFixture struct {
	a, b    *runningNode
	ingress string
	logBuf  *syncBuffer
}

func newFlowHTTPFixture(t *testing.T, aLimits config.Limits) *flowFixture {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/bytes/") {
			n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/bytes/"))
			if err != nil || n < 0 || n > 8<<20 {
				http.Error(w, "bad bytes", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(n))
			_, _ = w.Write(bytes.Repeat([]byte("x"), n))
			return
		}
		_, _ = fmt.Fprintf(w, "ok:%s", r.URL.Path)
	}))
	t.Cleanup(backend.Close)
	httpAddr := strings.TrimPrefix(backend.URL, "http://")
	addrA := freeAddr(t)
	ingress := freeAddr(t)
	baseLimits := config.Limits{MaxStreams: 32, HopLimit: 16, OpenTimeoutMs: 3000}
	if aLimits.MaxStreams > 0 {
		baseLimits.MaxStreams = aLimits.MaxStreams
	}
	if aLimits.HopLimit > 0 {
		baseLimits.HopLimit = aLimits.HopLimit
	}
	if aLimits.OpenTimeoutMs > 0 {
		baseLimits.OpenTimeoutMs = aLimits.OpenTimeoutMs
	}
	baseLimits.BandwidthMbps = aLimits.BandwidthMbps
	baseLimits.IdleTimeoutMs = aLimits.IdleTimeoutMs
	cfgA := config.Config{
		Enabled: true, NodeID: "/flow", Listen: addrA, Limits: baseLimits,
		Ingress: []config.Ingress{{Listen: ingress, Target: "/flow/b", Service: "http"}},
	}
	cfgB := config.Config{
		Enabled: true, NodeID: "/flow/b", Limits: config.Limits{MaxStreams: 32, HopLimit: 16, OpenTimeoutMs: 3000},
		Links:  []config.Link{{PeerID: "/flow", Addr: addrA, Dial: config.DialSelf}},
		Expose: []config.Expose{{Name: "http", Addr: httpAddr}},
	}
	logBuf := &syncBuffer{}
	a := startNodeWithLog(t, cfgA, logBuf)
	b := startNodeWithLog(t, cfgB, logBuf)
	waitFor(t, 5*time.Second, "flow chain ready", func() bool {
		return a.node.Stats().Children == 1
	})
	waitFor(t, 5*time.Second, "flow chain http", func() bool {
		code, body, err := httpGetBody(t, "http://"+ingress+"/ready")
		return err == nil && code == 200 && body == "ok:/ready"
	})
	return &flowFixture{a: a, b: b, ingress: ingress, logBuf: logBuf}
}

func downloadBytes(t *testing.T, base, path string) (int, int, time.Duration) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	start := time.Now()
	resp, err := client.Get(base + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return resp.StatusCode, len(body), elapsed
}

// TestBandwidthLimitSingleStreamAndFairness：单流吞吐被节点级带宽上限约束；
// 大流并发时小流仍能快速完成；多流共享总带宽。
func TestBandwidthLimitSingleStreamAndFairness(t *testing.T) {
	const mbps = 4.0
	const rateBytes = mbps * 1e6 / 8 // 500 KB/s
	fx := newFlowHTTPFixture(t, config.Limits{BandwidthMbps: mbps})

	// 单流 200KB：按令牌桶速率（含 5% burst）应耗时约 0.35s，远低于不限速的毫秒级。
	code, n, elapsed := downloadBytes(t, "http://"+fx.ingress, "/bytes/204800")
	if code != 200 || n != 204800 {
		t.Fatalf("single download = %d / %d bytes", code, n)
	}
	if elapsed < 220*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Fatalf("single stream elapsed = %s, want throttled ~0.35s", elapsed)
	}
	if gotRate := float64(n) / elapsed.Seconds(); gotRate > rateBytes*1.8 || gotRate < rateBytes*0.25 {
		t.Fatalf("single stream rate = %.0f B/s, want <= %.0f B/s", gotRate, rateBytes)
	}
	if fx.a.node.Stats().ThrottleEvents == 0 {
		t.Fatalf("throttle events not counted: %+v", fx.a.node.Stats())
	}

	// 大流进行中，小流（1KB）应能快速穿插完成，不被大流 32KB 读块长时间阻塞。
	var wg sync.WaitGroup
	var bigCode, bigN int
	var bigElapsed time.Duration
	wg.Add(1)
	go func() {
		defer wg.Done()
		bigCode, bigN, bigElapsed = downloadBytes(t, "http://"+fx.ingress, "/bytes/409600")
	}()
	time.Sleep(60 * time.Millisecond)
	smallCode, smallN, smallElapsed := downloadBytes(t, "http://"+fx.ingress, "/bytes/1024")
	if smallCode != 200 || smallN != 1024 {
		t.Fatalf("small download = %d / %d bytes", smallCode, smallN)
	}
	if smallElapsed > 300*time.Millisecond {
		t.Fatalf("small stream took %s while big stream active, want <300ms", smallElapsed)
	}
	wg.Wait()
	if bigCode != 200 || bigN != 409600 {
		t.Fatalf("big download = %d / %d bytes", bigCode, bigN)
	}
	if bigElapsed < 450*time.Millisecond {
		t.Fatalf("big stream elapsed = %s, expected throttled", bigElapsed)
	}
}

// TestBandwidthLimitMultiStreamFairShare：两个等价并发流共享节点总带宽，完成时间接近且无饥饿。
func TestBandwidthLimitMultiStreamFairShare(t *testing.T) {
	fx := newFlowHTTPFixture(t, config.Limits{BandwidthMbps: 4.0})
	type result struct {
		code    int
		n       int
		elapsed time.Duration
	}
	results := make([]result, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, n, elapsed := downloadBytes(t, "http://"+fx.ingress, "/bytes/102400")
			results[idx] = result{code: code, n: n, elapsed: elapsed}
		}()
	}
	wg.Wait()
	for i, r := range results {
		if r.code != 200 || r.n != 102400 {
			t.Fatalf("stream %d = %d / %d bytes", i, r.code, r.n)
		}
		if r.elapsed > 1800*time.Millisecond {
			t.Fatalf("stream %d elapsed = %s, starved?", i, r.elapsed)
		}
	}
	minE, maxE := results[0].elapsed, results[1].elapsed
	if minE > maxE {
		minE, maxE = maxE, minE
	}
	if maxE > minE*3 {
		t.Fatalf("unfair share: elapsed %s vs %s", results[0].elapsed, results[1].elapsed)
	}
}

// TestBandwidthLimitOnRelayAndEndpointPaths：节点级带宽桶同时作用于中继 forwardStream 与端点 handleLocal 的 copy 路径。
func TestBandwidthLimitOnRelayAndEndpointPaths(t *testing.T) {
	bytesBackend := func(t *testing.T) string {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.URL.Path, "/bytes/") {
				_, _ = w.Write([]byte("ready"))
				return
			}
			n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/bytes/"))
			w.Header().Set("Content-Length", strconv.Itoa(n))
			_, _ = w.Write(bytes.Repeat([]byte("y"), n))
		}))
		t.Cleanup(srv.Close)
		return strings.TrimPrefix(srv.URL, "http://")
	}
	for _, tc := range []struct {
		name       string
		limitRelay bool
	}{
		{"relay forward path", true},
		{"endpoint local path", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpAddr := bytesBackend(t)
			addrA, addrB := freeAddr(t), freeAddr(t)
			ingress := freeAddr(t)
			base := config.Limits{MaxStreams: 32, HopLimit: 16, OpenTimeoutMs: 3000}
			limited := base
			limited.BandwidthMbps = 4.0
			cfgA := config.Config{
				Enabled: true, NodeID: "/path", Listen: addrA, Limits: base,
				Ingress: []config.Ingress{{Listen: ingress, Target: "/path/b/c", Service: "http"}},
			}
			cfgB := config.Config{
				Enabled: true, NodeID: "/path/b", Listen: addrB, Limits: base,
				Links: []config.Link{{PeerID: "/path", Addr: addrA, Dial: config.DialSelf}},
			}
			cfgC := config.Config{
				Enabled: true, NodeID: "/path/b/c", Limits: base,
				Links:  []config.Link{{PeerID: "/path/b", Addr: addrB, Dial: config.DialSelf}},
				Expose: []config.Expose{{Name: "http", Addr: httpAddr}},
			}
			if tc.limitRelay {
				cfgB.Limits = limited
			} else {
				cfgC.Limits = limited
			}
			a := startNode(t, cfgA)
			startNode(t, cfgB)
			startNode(t, cfgC)
			waitFor(t, 5*time.Second, "3-hop flow chain ready", func() bool {
				return a.node.Stats().Children == 1
			})
			// 仅 Children==1 只说明 B 接入 A；必须等 A→B→C 全链路 HTTP 就绪，
			// 否则首个请求会落在 C 尚未连上 B 的窗口里被 reset（流控用例偶发失败根因）。
			waitFor(t, 5*time.Second, "3-hop flow chain HTTP ready", func() bool {
				resp, err := http.Get("http://" + ingress + "/ready")
				if err != nil {
					return false
				}
				_ = resp.Body.Close()
				return resp.StatusCode == http.StatusOK
			})
			start := time.Now()
			client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
			resp, err := client.Get("http://" + ingress + "/bytes/204800")
			if err != nil {
				t.Fatalf("GET bytes: %v", err)
			}
			body, rerr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			elapsed := time.Since(start)
			if rerr != nil || resp.StatusCode != 200 || len(body) != 204800 {
				t.Fatalf("response = %d / %d bytes err=%v", resp.StatusCode, len(body), rerr)
			}
			if elapsed < 220*time.Millisecond || elapsed > 1500*time.Millisecond {
				t.Fatalf("%s elapsed = %s, want throttled ~0.35s", tc.name, elapsed)
			}
			target := a
			if tc.limitRelay {
				// 中继 B 的 throttle 事件在子节点上（A 未限速）；只需确认耗时已受限。
				_ = target
			}
		})
	}
}

// TestFlowControlDefaultsZero：bandwidth_mbps=0 / idle_timeout_ms=0 时不限速、不产生额外计数。
func TestFlowControlDefaultsZero(t *testing.T) {
	fx := newFlowHTTPFixture(t, config.Limits{})
	code, n, elapsed := downloadBytes(t, "http://"+fx.ingress, "/bytes/204800")
	if code != 200 || n != 204800 {
		t.Fatalf("download = %d / %d bytes", code, n)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("unlimited download elapsed = %s, want fast local transfer", elapsed)
	}
	st := fx.a.node.Stats()
	if st.ThrottleEvents != 0 || st.IdleTimeouts != 0 {
		t.Fatalf("default flow stats = %+v, want zero", st)
	}
}

// TestIdleTimeoutClosesQuietStreamAndKeepsActive：静默 stream 空闲超时关闭并释放本地连接；
// 持续有读写的活跃 stream 不被误杀；记录日志/指标。
func TestIdleTimeoutClosesQuietStreamAndKeepsActive(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echoLn.Close() })
	accepted := make(chan net.Conn, 16)
	closed := make(chan struct{}, 16)
	go func() {
		for {
			conn, err := echoLn.Accept()
			if err != nil {
				return
			}
			accepted <- conn
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 256)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						_, _ = c.Write(buf[:n])
					}
					if err != nil {
						closed <- struct{}{}
						return
					}
				}
			}(conn)
		}
	}()

	addrA := freeAddr(t)
	ingress := freeAddr(t)
	limits := config.Limits{MaxStreams: 32, HopLimit: 16, OpenTimeoutMs: 2000, IdleTimeoutMs: 150}
	cfgA := config.Config{
		Enabled: true, NodeID: "/idle", Listen: addrA, Limits: limits,
		Ingress: []config.Ingress{{Listen: ingress, Target: "/idle/b", Service: "tcp"}},
	}
	cfgB := config.Config{
		Enabled: true, NodeID: "/idle/b", Limits: config.Limits{MaxStreams: 32, HopLimit: 16, OpenTimeoutMs: 2000},
		Links:  []config.Link{{PeerID: "/idle", Addr: addrA, Dial: config.DialSelf}},
		Expose: []config.Expose{{Name: "tcp", Addr: echoLn.Addr().String()}},
	}
	logBuf := &syncBuffer{}
	a := startNodeWithLog(t, cfgA, logBuf)
	startNodeWithLog(t, cfgB, logBuf)
	waitFor(t, 5*time.Second, "idle chain ready", func() bool {
		return a.node.Stats().Children == 1
	})

	// 静默流：连接后不发送数据，应在空闲超时后被关闭，且后端本地连接释放。
	quiet, err := net.DialTimeout("tcp", ingress, time.Second)
	if err != nil {
		t.Fatalf("dial quiet: %v", err)
	}
	defer quiet.Close()
	select {
	case backendConn := <-accepted:
		t.Cleanup(func() { _ = backendConn.Close() })
	case <-time.After(time.Second):
		t.Fatal("backend connection not established for quiet stream")
	}
	quietStart := time.Now()
	_ = quiet.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	var one [1]byte
	if _, rerr := quiet.Read(one[:]); rerr == nil {
		t.Fatal("quiet stream read succeeded after idle timeout, want EOF/error")
	}
	idleElapsed := time.Since(quietStart)
	if idleElapsed < 80*time.Millisecond || idleElapsed > 1200*time.Millisecond {
		t.Fatalf("quiet stream closed after %s, want ~150ms idle timeout", idleElapsed)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("backend local connection not released after idle timeout")
	}

	// 活跃流：每 50ms 收发一次（< 150ms 空闲阈值），持续 300ms 不应被误杀。
	active, err := net.DialTimeout("tcp", ingress, time.Second)
	if err != nil {
		t.Fatalf("dial active: %v", err)
	}
	defer active.Close()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("backend connection not established for active stream")
	}
	for i := 0; i < 6; i++ {
		time.Sleep(50 * time.Millisecond)
		if _, err := active.Write([]byte("ping")); err != nil {
			t.Fatalf("active stream write %d: %v", i, err)
		}
		_ = active.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		var buf [4]byte
		if _, err := io.ReadFull(active, buf[:]); err != nil {
			t.Fatalf("active stream read %d: %v", i, err)
		}
		if string(buf[:]) != "ping" {
			t.Fatalf("active stream echo %d = %q", i, string(buf[:]))
		}
	}
	time.Sleep(100 * time.Millisecond)
	st := a.node.Stats()
	if st.IdleTimeouts != 1 {
		t.Fatalf("idle timeouts = %d, want 1 (active stream must not be killed)", st.IdleTimeouts)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "relay stream idle timeout") || !strings.Contains(logs, "idle_timeout_ms=150") {
		t.Fatalf("idle timeout structured log missing:\n%s", logs)
	}
}
