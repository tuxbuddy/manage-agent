package relay_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
	"github.com/tuxbuddy/manage-agent/plugins/relay/relay"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve addr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// ---- 测试 PKI（自签 CA + 每节点证书，SAN 含 127.0.0.1） ----

type testPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caFile string
	seq    int64
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "relay-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	writePEM(t, caFile, "CERTIFICATE", der)
	return &testPKI{caCert: caCert, caKey: key, caFile: caFile}
}

func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func (p *testPKI) issue(t *testing.T, name string) (certFile, keyFile string) {
	t.Helper()
	p.seq++
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen node key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.seq + 100),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("sign node cert: %v", err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, name+".crt")
	keyFile = filepath.Join(dir, name+".key")
	writePEM(t, certFile, "CERTIFICATE", der)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal node key: %v", err)
	}
	writePEM(t, keyFile, "PRIVATE KEY", keyDER)
	return certFile, keyFile
}

func (p *testPKI) tlsFor(t *testing.T, name string) config.TLSConfig {
	cert, key := p.issue(t, name)
	return config.TLSConfig{CAFile: p.caFile, CertFile: cert, KeyFile: key}
}

// ---- 节点运行辅助 ----

type runningNode struct {
	node   *relay.Node
	cancel context.CancelFunc
	done   chan struct{}
}

func startNode(t *testing.T, cfg config.Config) *runningNode {
	t.Helper()
	node, err := relay.New(cfg, testLogger())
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

func (r *runningNode) stop() {
	r.cancel()
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
	}
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// chainFixture 搭 A(/a) → B(/a/b) → C(/a/b/c) → D(/a/b/c/d) 四节点链，
// D 暴露 http 与 restricted 两个服务，A 起本地 ingress 端口转发。
type chainFixture struct {
	a, b, c, d *runningNode
	cfgA       config.Config
	cfgB       config.Config
	cfgC       config.Config
	cfgD       config.Config
	ingress    string
	httpAddr   string
}

func newChain(t *testing.T, tlsOn bool, pki *testPKI, hopLimit int) *chainFixture {
	t.Helper()
	if tlsOn && pki == nil {
		pki = newTestPKI(t)
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "ok:%s", r.URL.Path)
	}))
	t.Cleanup(backend.Close)
	httpAddr := strings.TrimPrefix(backend.URL, "http://")

	addrA, addrB, addrC := freeAddr(t), freeAddr(t), freeAddr(t)
	ingress := freeAddr(t)
	tlsA := config.TLSConfig{}
	tlsB := config.TLSConfig{}
	tlsC := config.TLSConfig{}
	tlsD := config.TLSConfig{}
	if tlsOn {
		tlsA = pki.tlsFor(t, "a")
		tlsB = pki.tlsFor(t, "b")
		tlsC = pki.tlsFor(t, "c")
		tlsD = pki.tlsFor(t, "d")
	}
	limits := config.Limits{MaxStreams: 64, HopLimit: 16, OpenTimeoutMs: 2000}
	if hopLimit > 0 {
		limits.HopLimit = hopLimit
	}

	cfgA := config.Config{
		Enabled: true, NodeID: "/a", Listen: addrA, TLS: tlsA, Limits: limits,
		Ingress: []config.Ingress{{Listen: ingress, Target: "/a/b/c/d", Service: "http"}},
	}
	cfgB := config.Config{
		Enabled: true, NodeID: "/a/b", Listen: addrB, TLS: tlsB, Limits: limits,
		Links: []config.Link{{PeerID: "/a", Addr: addrA, Dial: config.DialSelf}},
	}
	cfgC := config.Config{
		Enabled: true, NodeID: "/a/b/c", Listen: addrC, TLS: tlsC, Limits: limits,
		Links: []config.Link{{PeerID: "/a/b", Addr: addrB, Dial: config.DialSelf}},
	}
	cfgD := config.Config{
		Enabled: true, NodeID: "/a/b/c/d", TLS: tlsD, Limits: limits,
		Links: []config.Link{{PeerID: "/a/b/c", Addr: addrC, Dial: config.DialSelf}},
		Expose: []config.Expose{
			{Name: "http", Addr: httpAddr},
			{Name: "restricted", Addr: httpAddr, AllowFrom: []string{"/other"}},
		},
	}

	fx := &chainFixture{ingress: ingress, httpAddr: httpAddr,
		cfgA: cfgA, cfgB: cfgB, cfgC: cfgC, cfgD: cfgD}
	fx.a = startNode(t, cfgA)
	fx.b = startNode(t, cfgB)
	fx.c = startNode(t, cfgC)
	fx.d = startNode(t, cfgD)
	return fx
}

// newE2EChain 搭四节点链并启用/关闭入口与端点的端到端内层加密：
// ingressE2E 控制 A 的 ingress[].e2e，exposeE2E 控制 D 的 expose[].e2e；
// mismatchCA=true 时 A 的内层证书来自另一套 CA（用于验证握手失败 fail-closed）。
func newE2EChain(t *testing.T, ingressE2E, exposeE2E, mismatchCA bool) *chainFixture {
	t.Helper()
	outerPKI := newTestPKI(t)
	innerPKI := newTestPKI(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "ok:%s", r.URL.Path)
	}))
	t.Cleanup(backend.Close)
	httpAddr := strings.TrimPrefix(backend.URL, "http://")
	addrA, addrB, addrC := freeAddr(t), freeAddr(t), freeAddr(t)
	ingress := freeAddr(t)
	aCert, aKey := innerPKI.issue(t, "e2e-a")
	dCert, dKey := innerPKI.issue(t, "e2e-d")
	aInner := config.E2ETLSConfig{CAFile: innerPKI.caFile, CertFile: aCert, KeyFile: aKey, ServerName: "localhost"}
	dInner := config.E2ETLSConfig{CAFile: innerPKI.caFile, CertFile: dCert, KeyFile: dKey, ServerName: "localhost"}
	if mismatchCA {
		wrongPKI := newTestPKI(t)
		wrongCert, wrongKey := wrongPKI.issue(t, "e2e-a-wrong")
		aInner = config.E2ETLSConfig{CAFile: wrongPKI.caFile, CertFile: wrongCert, KeyFile: wrongKey, ServerName: "localhost"}
	}
	limits := config.Limits{MaxStreams: 64, HopLimit: 16, OpenTimeoutMs: 2000}
	cfgA := config.Config{
		Enabled: true, NodeID: "/a", Listen: addrA, TLS: outerPKI.tlsFor(t, "a-outer"), Limits: limits,
		Ingress: []config.Ingress{{Listen: ingress, Target: "/a/b/c/d", Service: "http", E2E: ingressE2E}},
	}
	if ingressE2E {
		cfgA.E2E = config.E2EConfig{Enabled: true, TLS: aInner}
	}
	cfgB := config.Config{
		Enabled: true, NodeID: "/a/b", Listen: addrB, TLS: outerPKI.tlsFor(t, "b-outer"), Limits: limits,
		Links: []config.Link{{PeerID: "/a", Addr: addrA, Dial: config.DialSelf}},
	}
	cfgC := config.Config{
		Enabled: true, NodeID: "/a/b/c", Listen: addrC, TLS: outerPKI.tlsFor(t, "c-outer"), Limits: limits,
		Links: []config.Link{{PeerID: "/a/b", Addr: addrB, Dial: config.DialSelf}},
	}
	cfgD := config.Config{
		Enabled: true, NodeID: "/a/b/c/d", TLS: outerPKI.tlsFor(t, "d-outer"), Limits: limits,
		Links:  []config.Link{{PeerID: "/a/b/c", Addr: addrC, Dial: config.DialSelf}},
		Expose: []config.Expose{{Name: "http", Addr: httpAddr, E2E: exposeE2E}},
	}
	if exposeE2E {
		cfgD.E2E = config.E2EConfig{Enabled: true, TLS: dInner}
	}
	fx := &chainFixture{ingress: ingress, httpAddr: httpAddr, cfgA: cfgA, cfgB: cfgB, cfgC: cfgC, cfgD: cfgD}
	fx.a = startNode(t, cfgA)
	fx.b = startNode(t, cfgB)
	fx.c = startNode(t, cfgC)
	fx.d = startNode(t, cfgD)
	return fx
}

func (fx *chainFixture) waitReady(t *testing.T) {
	t.Helper()
	waitFor(t, 5*time.Second, "chain tunnels established", func() bool {
		return fx.a.node.Stats().Children == 1 && fx.b.node.Stats().Children == 1 &&
			fx.c.node.Stats().Children == 1 && fx.d.node.Stats().HasParent
	})
}

func httpGetBody(t *testing.T, url string) (int, string, error) {
	t.Helper()
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

// ---- 用例 ----

func TestChainIngressHTTPAndDial(t *testing.T) {
	fx := newChain(t, true, nil, 0)
	fx.waitReady(t)

	// 经 ingress 本地端口转发访问 D 的 HTTP 服务（同一 TCP 连接复用 → 单一 stream 多次请求）。
	client := &http.Client{Timeout: 3 * time.Second}
	waitFor(t, 5*time.Second, "ingress http request", func() bool {
		resp, err := client.Get("http://" + fx.ingress + "/ping")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode == 200 && string(body) == "ok:/ping"
	})
	for i := 0; i < 3; i++ {
		code, body, err := httpGetBody(t, fmt.Sprintf("http://%s/req%d", fx.ingress, i))
		if err != nil {
			t.Fatalf("keepalive request %d: %v", i, err)
		}
		if code != 200 || body != fmt.Sprintf("ok:/req%d", i) {
			t.Fatalf("request %d = %d %q", i, code, body)
		}
	}

	// 直接 Dial API：跨 3 跳到达 D 的 expose 服务。
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := fx.a.node.Dial(ctx, "/a/b/c/d", "http")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_, _ = conn.Write([]byte("GET /direct HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	raw, _ := io.ReadAll(conn)
	_ = conn.Close()
	if !strings.Contains(string(raw), "ok:/direct") {
		t.Fatalf("direct dial response = %q", string(raw))
	}

	// 错误面：服务未暴露 / target 无路由 / allow_from 拒绝。
	if _, err := fx.a.node.Dial(ctx, "/a/b/c/d", "nope"); relay.CodeOf(err) != relay.ErrCodeDenied {
		t.Fatalf("unexposed service code = %q (err=%v), want denied", relay.CodeOf(err), err)
	}
	if _, err := fx.a.node.Dial(ctx, "/a/zzz", "http"); relay.CodeOf(err) != relay.ErrCodeNoRoute {
		t.Fatalf("unknown target code = %q (err=%v), want no_route", relay.CodeOf(err), err)
	}
	if _, err := fx.a.node.Dial(ctx, "/a/b/c/d", "restricted"); relay.CodeOf(err) != relay.ErrCodeDenied {
		t.Fatalf("restricted service code = %q (err=%v), want denied", relay.CodeOf(err), err)
	}

	// 统计：中间跳与端点都处理了 stream（入口节点是开流方，不计数入站流）。
	if fx.c.node.Stats().StreamsTotal == 0 || fx.d.node.Stats().StreamsTotal == 0 {
		t.Fatalf("stream counters not incremented: C=%+v D=%+v", fx.c.node.Stats(), fx.d.node.Stats())
	}
}

func TestChainE2EEncryptionAndNegotiation(t *testing.T) {
	fx := newE2EChain(t, true, true, false)
	fx.waitReady(t)

	// 内层加密开启：经 A 入口访问 D 的暴露服务成功。
	waitFor(t, 5*time.Second, "e2e ingress http", func() bool {
		code, body, err := httpGetBody(t, "http://"+fx.ingress+"/secret")
		return err == nil && code == 200 && body == "ok:/secret"
	})

	// 直接 DialWithOptions(E2E=true) 成功。
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := fx.a.node.DialWithOptions(ctx, "/a/b/c/d", "http", relay.DialOptions{E2E: true})
	if err != nil {
		t.Fatalf("DialWithOptions(E2E): %v", err)
	}
	_, _ = conn.Write([]byte("GET /direct-e2e HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	raw, _ := io.ReadAll(conn)
	_ = conn.Close()
	if !strings.Contains(string(raw), "ok:/direct-e2e") {
		t.Fatalf("direct e2e response = %q", string(raw))
	}

	// 入口未声明 e2e 而端点要求 e2e：明确拒绝，不降级明文。
	if _, err := fx.a.node.Dial(ctx, "/a/b/c/d", "http"); relay.CodeOf(err) != relay.ErrCodeDenied {
		t.Fatalf("plaintext dial to e2e expose code = %q (err=%v), want denied", relay.CodeOf(err), err)
	}
}

func TestChainE2ENegotiationMismatchRejected(t *testing.T) {
	// 入口开 e2e、端点关 e2e：端点拒绝 denied。
	fx := newE2EChain(t, true, false, false)
	fx.waitReady(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := fx.a.node.DialWithOptions(ctx, "/a/b/c/d", "http", relay.DialOptions{E2E: true})
	if relay.CodeOf(err) != relay.ErrCodeDenied {
		t.Fatalf("ingress e2e / expose plain code = %q (err=%v), want denied", relay.CodeOf(err), err)
	}
	if !strings.Contains(err.Error(), "does not enable e2e") {
		t.Fatalf("mismatch message = %q", err.Error())
	}
	if code, _, herr := httpGetBody(t, "http://"+fx.ingress+"/secret"); herr == nil && code == 200 {
		t.Fatalf("ingress e2e mismatch unexpectedly succeeded: %d", code)
	}

	// 入口关 e2e、端点开 e2e：端点拒绝，明确提示 requires e2e。
	fx2 := newE2EChain(t, false, true, false)
	fx2.waitReady(t)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	_, err = fx2.a.node.Dial(ctx2, "/a/b/c/d", "http")
	if relay.CodeOf(err) != relay.ErrCodeDenied {
		t.Fatalf("ingress plain / expose e2e code = %q (err=%v), want denied", relay.CodeOf(err), err)
	}
	if !strings.Contains(err.Error(), "requires e2e") {
		t.Fatalf("mismatch message = %q", err.Error())
	}
}

func TestChainE2EWrongCAFailsClosed(t *testing.T) {
	fx := newE2EChain(t, true, true, true)
	fx.waitReady(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := fx.a.node.DialWithOptions(ctx, "/a/b/c/d", "http", relay.DialOptions{E2E: true})
	if relay.CodeOf(err) != relay.ErrCodeE2EFailed {
		t.Fatalf("wrong inner CA code = %q (err=%v), want e2e_failed", relay.CodeOf(err), err)
	}
	if fx.a.node.Stats().OpenResults[relay.ErrCodeE2EFailed] == 0 {
		t.Fatalf("entry e2e_failed stats not incremented: %+v", fx.a.node.Stats().OpenResults)
	}
	if code, _, herr := httpGetBody(t, "http://"+fx.ingress+"/secret"); herr == nil && code == 200 {
		t.Fatalf("wrong inner CA unexpectedly served plaintext: %d", code)
	}
}

func TestHopLimitStopsRunawayForwarding(t *testing.T) {
	// hop_limit=2：A 发起 Hops=2 → B 转发 1 → C 转发 0 → D 收到 0 报 loop。
	fx := newChain(t, true, nil, 2)
	fx.waitReady(t)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := fx.a.node.Dial(ctx, "/a/b/c/d", "http")
	if relay.CodeOf(err) != relay.ErrCodeLoop {
		t.Fatalf("code = %q (err=%v), want loop", relay.CodeOf(err), err)
	}
}

func TestTLSMismatchRejectsTunnel(t *testing.T) {
	pki1 := newTestPKI(t)
	pki2 := newTestPKI(t)
	fx := newChain(t, true, pki1, 0)
	// 用另一套 CA 签发的证书重启 D：与 C 的 mTLS 握手必然失败，D 永远挂不上。
	fx.d.stop()
	cfgD := fx.cfgD
	cfgD.TLS = pki2.tlsFor(t, "d-wrong-ca")
	fx.d = startNode(t, cfgD)
	fx.waitReadyPartial(t)

	time.Sleep(400 * time.Millisecond)
	if fx.c.node.Stats().Children != 0 {
		t.Fatalf("C should not accept a peer from another CA: %+v", fx.c.node.Stats())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := fx.a.node.Dial(ctx, "/a/b/c/d", "http")
	if relay.CodeOf(err) != relay.ErrCodeNoRoute {
		t.Fatalf("code = %q (err=%v), want no_route", relay.CodeOf(err), err)
	}
}

// waitReadyPartial 等前 3 跳就绪（D 因证书不匹配预期挂不上）。
func (fx *chainFixture) waitReadyPartial(t *testing.T) {
	t.Helper()
	waitFor(t, 5*time.Second, "first three hops established", func() bool {
		return fx.a.node.Stats().Children == 1 && fx.b.node.Stats().Children == 1 &&
			fx.c.node.Stats().Children == 0
	})
}

func TestReconnectAfterMiddleNodeRestart(t *testing.T) {
	fx := newChain(t, true, nil, 0)
	fx.waitReady(t)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	waitFor(t, 5*time.Second, "initial dial works", func() bool {
		conn, err := fx.a.node.Dial(ctx, "/a/b/c/d", "http")
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	})

	// 杀掉中间节点 C：B 的子路由被摘除，A.Dial 立刻拿到明确错误码（不假装透明重连）。
	fx.c.stop()
	waitFor(t, 5*time.Second, "route removed after C stop", func() bool {
		return fx.b.node.Stats().Children == 0
	})
	if _, err := fx.a.node.Dial(ctx, "/a/b/c/d", "http"); relay.CodeOf(err) != relay.ErrCodeNoRoute {
		t.Fatalf("code after C stop = %q (err=%v), want no_route", relay.CodeOf(err), err)
	}

	// 重启 C（相同监听地址）：C 重连 B、D 重连 C，链路自动恢复。
	fx.c = startNode(t, fx.cfgC)
	fx.waitReady(t)
	waitFor(t, 10*time.Second, "dial recovers after C restart", func() bool {
		conn, err := fx.a.node.Dial(ctx, "/a/b/c/d", "http")
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	})
}

// 正向可达场景：父节点 dial 子节点（dial: peer 的反面），不要求子节点出站；
// 同时覆盖明文模式（未配 tls）。
func TestParentDialsChildForwardLink(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echoLn.Close() })
	go func() {
		for {
			conn, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	addrB := freeAddr(t)
	limits := config.Limits{MaxStreams: 16, HopLimit: 8, OpenTimeoutMs: 2000}
	cfgA := config.Config{
		Enabled: true, NodeID: "/a", Limits: limits,
		Links: []config.Link{{PeerID: "/a/b", Addr: addrB, Dial: config.DialSelf}},
	}
	cfgB := config.Config{
		Enabled: true, NodeID: "/a/b", Listen: addrB, Limits: limits,
		Expose: []config.Expose{{Name: "echo", Addr: echoLn.Addr().String()}},
	}
	a := startNode(t, cfgA)
	b := startNode(t, cfgB)
	waitFor(t, 5*time.Second, "parent dialed child", func() bool {
		return a.node.Stats().Children == 1 && b.node.Stats().HasParent
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := a.node.Dial(ctx, "/a/b", "echo")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("echo = %q", string(buf))
	}
}

func TestIsPrefix(t *testing.T) {
	cases := []struct {
		parent, child string
		want          bool
	}{
		{"/a", "/a", true},
		{"/a", "/a/b", true},
		{"/a", "/a/b/c", true},
		{"/a", "/ab", false},
		{"/a/b", "/a", false},
		{"/", "/a/b", true},
		{"/a", "/", false},
	}
	for _, tc := range cases {
		if got := relay.IsPrefix(tc.parent, tc.child); got != tc.want {
			t.Errorf("IsPrefix(%q, %q) = %v, want %v", tc.parent, tc.child, got, tc.want)
		}
	}
}
