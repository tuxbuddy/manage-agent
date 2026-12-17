package relay

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/hashicorp/yamux"

	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
)

// Version 是节点实现版本（握手携带，便于排障）。
const Version = "relay/1.0.0"

const (
	keepAliveInterval = 15 * time.Second
	dialBackoffMin    = 1 * time.Second
	dialBackoffMax    = 5 * time.Second
	// crlWatchInterval 是运行中会话的 CRL 复查周期：承担对端证书被吊销后
	// 及时断开既有会话（无需等待重连）与 CRL 过期 fail-closed。
	crlWatchInterval = 1 * time.Second

	// OpenResultOK 是 OPEN 成功的固定结果标签。
	OpenResultOK       = "ok"
	openResultCount    = 9
	logSamplePerSecond = 20
	logFieldLimit      = 128
)

// openResultCodes 是 OPEN 结果的固定有界标签集合（指标标签只允许取这些值）。
var openResultCodes = [openResultCount]string{
	OpenResultOK, ErrCodeNoRoute, ErrCodeDenied, ErrCodeUnreachable,
	ErrCodeDeadline, ErrCodeLoop, ErrCodeBusy, ErrCodeBadRequest, ErrCodeE2EFailed,
}

// OpenResultCodes 返回 OPEN 结果分类标签的副本（供遥测指标构造/字典测试使用）。
func OpenResultCodes() []string {
	out := make([]string, openResultCount)
	copy(out, openResultCodes[:])
	return out
}

func openResultIndex(code string) int {
	for i, item := range openResultCodes {
		if item == code {
			return i
		}
	}
	return -1
}

// normalizeOpenResultCode 把空/未知错误码收敛到有界分类，避免指标标签高基数。
func normalizeOpenResultCode(code string) string {
	if openResultIndex(code) >= 0 {
		return code
	}
	if strings.TrimSpace(code) == "" {
		return ErrCodeUnreachable
	}
	return ErrCodeBadRequest
}

// Node 是一个中继节点实例（入口/中继/端点三种角色同一实现）。
type Node struct {
	cfg config.Config
	log *slog.Logger

	// tlsServer 仅监听器使用；tlsBase 是出站 dial 的模板（按对端地址克隆）。
	tlsServer *tls.Config
	tlsBase   *tls.Config
	caCert    *x509.Certificate
	crl       *crlChecker
	// e2eServer / e2eClientBase 是 A↔D 内层 TLS 1.3 配置（仅 e2e.enabled=true 时加载）。
	e2eServer     *tls.Config
	e2eClientBase *tls.Config

	ctx       context.Context
	cancel    context.CancelFunc
	auditSink func(OpenAuditEvent)

	wg        sync.WaitGroup
	listeners []net.Listener
	closed    atomic.Bool

	mu         sync.Mutex
	children   map[string]*peerSession         // peerID -> active child session（路由表）
	childPool  map[string]map[int]*peerSession // HA: peerID -> priority -> all child sessions
	parent     *peerSession                    // active parent session
	parentPool map[string]map[int]*peerSession // HA: peerID -> priority -> all parent sessions
	// childFailedOver / parentFailedOver 记录该 peer 已发生过故障接管：
	// 一旦为 true，failback=false 时更好的主链路恢复不再自动回切。
	childFailedOver  map[string]bool
	parentFailedOver map[string]bool

	activeStreams atomic.Int64
	streamsTotal  atomic.Int64
	dialFailures  atomic.Int64
	reconnects    atomic.Int64
	failovers     atomic.Int64
	bytesRx       atomic.Int64
	// 流控（manage-agent#105）：默认零值 = 不建令牌桶、不启用空闲看门狗。
	rateLimiter    *rateLimiter
	idleTimeout    time.Duration
	throttleEvents atomic.Int64
	idleTimeouts   atomic.Int64
	bytesTx        atomic.Int64
	openResults    [openResultCount]atomic.Int64

	// 拒绝日志采样状态：按秒窗口限流，防止刷屏。
	logMu     sync.Mutex
	logWindow time.Time
	logCount  int
}

type peerSession struct {
	nodeID    string
	sess      *yamux.Session
	conn      net.Conn
	peerCert  *x509.Certificate
	isParent  bool
	priority  int
	addr      string
	failback  bool
	created   time.Time
	closeOnce sync.Once
}

func (p *peerSession) close() {
	p.closeOnce.Do(func() {
		_ = p.sess.Close()
		_ = p.conn.Close()
	})
}

// Stats 是节点运行态只读快照（测试 / 遥测指标用）。
type Stats struct {
	NodeID    string
	Children  int
	HasParent bool
	// ChildSessions / ParentSessions 含 HA 备链路会话（默认关闭时分别等于 Children / 0|1）。
	ChildSessions  int
	ParentSessions int
	ActiveStreams  int64
	StreamsTotal   int64
	DialFailures   int64
	Reconnects     int64
	// ThrottleEvents / IdleTimeouts 是限速等待与空闲超时关闭累计次数（manage-agent#105）。
	ThrottleEvents int64
	IdleTimeouts   int64
	// BytesRx/BytesTx 是隧道 stream 上读入/写出的累计字节数。
	BytesRx int64
	BytesTx int64
	// OpenResults 是按固定结果分类（ok/no_route/denied/unreachable/deadline/loop/busy/bad_request/e2e_failed）
	// 累计的 OPEN 次数；始终包含全部 9 个键（零值也返回）。
	OpenResults map[string]int64
	// Failovers 是主备链路切换（故障接管/回切）累计次数（manage-agent#104）。
	Failovers int64
	// ActiveUplinkPriority / ActiveUplinkAddr 是当前 active 上游父链路（无则 -1/空）。
	ActiveUplinkPriority int
	ActiveUplinkAddr     string
}

// New 构造节点并校验配置/TLS 材料（不监听、不拨号，Run 才启动）。
func New(cfg config.Config, log *slog.Logger) (*Node, error) {
	return NewWithOptions(cfg, log, Options{})
}

// NewWithOptions 构造节点并注入可选依赖（OPEN 审计 sink 等）。
func NewWithOptions(cfg config.Config, log *slog.Logger, opts Options) (*Node, error) {
	if !cfg.Enabled {
		return nil, fmt.Errorf("relay is disabled (relay.enabled=false)")
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	n := &Node{
		cfg:              cfg,
		log:              log.With("node_id", cfg.NodeID),
		children:         make(map[string]*peerSession),
		childPool:        make(map[string]map[int]*peerSession),
		parentPool:       make(map[string]map[int]*peerSession),
		childFailedOver:  make(map[string]bool),
		parentFailedOver: make(map[string]bool),
		auditSink:        opts.AuditSink,
	}
	if cfg.TLS.EnabledForUse() {
		if err := n.initTLS(); err != nil {
			return nil, err
		}
	} else {
		n.log.Warn("relay TLS is not configured: tunnel traffic is plaintext (configure tls.ca_file/cert_file/key_file for mTLS)")
	}
	if cfg.E2E.Enabled {
		if err := n.initE2ETLS(); err != nil {
			return nil, err
		}
	}
	if cfg.Limits.BandwidthMbps > 0 {
		n.rateLimiter = newRateLimiter(cfg.Limits.BandwidthMbps)
	}
	if cfg.Limits.IdleTimeoutMs > 0 {
		n.idleTimeout = time.Duration(cfg.Limits.IdleTimeoutMs) * time.Millisecond
	}
	return n, nil
}

// initE2ETLS 加载内层 mTLS 证书材料（TLS 1.3 双向认证：A 校 D、D 校 A）。
func (n *Node) initE2ETLS() error {
	tlsCfg := n.cfg.E2E.TLS
	cert, err := tls.LoadX509KeyPair(strings.TrimSpace(tlsCfg.CertFile), strings.TrimSpace(tlsCfg.KeyFile))
	if err != nil {
		return fmt.Errorf("load relay e2e keypair: %w", err)
	}
	caPEM, err := os.ReadFile(strings.TrimSpace(tlsCfg.CAFile))
	if err != nil {
		return fmt.Errorf("read relay e2e ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("relay e2e ca file has no valid certificate")
	}
	n.e2eServer = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	n.e2eClientBase = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   strings.TrimSpace(tlsCfg.ServerName),
	}
	return nil
}

func (n *Node) initTLS() error {
	if _, err := n.loadOwnKeyPair(); err != nil {
		return fmt.Errorf("load relay keypair: %w", err)
	}
	caPEM, err := os.ReadFile(n.cfg.TLS.CAFile)
	if err != nil {
		return fmt.Errorf("read relay ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return fmt.Errorf("relay ca file has no valid certificate")
	}
	block, _ := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return fmt.Errorf("relay ca file contains no CERTIFICATE")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse relay ca certificate: %w", err)
	}
	n.caCert = caCert
	if strings.TrimSpace(n.cfg.TLS.CRLFile) != "" {
		checker, err := newCRLChecker(n.cfg.TLS.CRLFile, caCert)
		if err != nil {
			return fmt.Errorf("load relay CRL: %w", err)
		}
		n.crl = checker
	}
	n.tlsServer = &tls.Config{
		MinVersion: tls.VersionTLS13,
		// 每次握手从磁盘读取最新证书/私钥：控制面轮换证书后无需重启 relay
		// 进程即可让新握手生效（已有会话由 CRL 复查按吊销结果断开重连）。
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return n.loadOwnKeyPair()
		},
		ClientCAs:  pool,
		ClientAuth: tls.RequireAndVerifyClientCert,
	}
	n.tlsBase = &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return n.loadOwnKeyPair()
		},
		RootCAs:    pool,
		ServerName: n.cfg.TLS.ServerName,
	}
	return nil
}

// loadOwnKeyPair 从磁盘加载当前证书/私钥。agent 轮换证书时原子替换两个
// 文件，存在极短的「新证书 + 旧私钥」窗口；遇到不匹配短暂重试后失败
// （fail-closed，不长期沿用可能已吊销的旧证书）。
func (n *Node) loadOwnKeyPair() (*tls.Certificate, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		cert, err := tls.LoadX509KeyPair(n.cfg.TLS.CertFile, n.cfg.TLS.KeyFile)
		if err == nil {
			return &cert, nil
		}
		lastErr = err
		if attempt < 2 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	return nil, lastErr
}

// Run 启动监听/出站链路/入口转发并阻塞直到 ctx 取消或致命错误；返回时
// 已关闭全部监听与会话（活跃流随之报错，由上层重试）。
func (n *Node) Run(ctx context.Context) error {
	if n.closed.Load() {
		return fmt.Errorf("relay node already closed")
	}
	n.ctx, n.cancel = context.WithCancel(ctx)
	defer n.cancel()

	// 先绑定全部监听端口：绑定失败直接返回错误（启动期暴露，不带病运行）。
	var lns []net.Listener
	if strings.TrimSpace(n.cfg.Listen) != "" {
		ln, err := net.Listen("tcp", n.cfg.Listen)
		if err != nil {
			n.closeListeners(lns)
			return fmt.Errorf("relay listen %s: %w", n.cfg.Listen, err)
		}
		lns = append(lns, ln)
		n.log.Info("relay tunnel listener started", "listen", n.cfg.Listen, "tls", n.tlsServer != nil)
	}
	for _, ing := range n.cfg.Ingress {
		ln, err := net.Listen("tcp", ing.Listen)
		if err != nil {
			n.closeListeners(lns)
			return fmt.Errorf("relay ingress listen %s: %w", ing.Listen, err)
		}
		lns = append(lns, ln)
		n.log.Info("relay ingress listener started", "listen", ing.Listen, "target", ing.Target, "service", ing.Service)
	}
	n.listeners = lns
	listenerIdx := 0
	if strings.TrimSpace(n.cfg.Listen) != "" {
		n.wg.Add(1)
		go n.acceptTunnelLoop(lns[listenerIdx])
		listenerIdx++
	}
	for _, ing := range n.cfg.Ingress {
		n.wg.Add(1)
		go n.acceptIngressLoop(lns[listenerIdx], ing)
		listenerIdx++
	}
	for _, link := range n.cfg.Links {
		if link.Dial != config.DialSelf {
			continue
		}
		n.wg.Add(1)
		go n.dialLoop(link)
	}
	if n.crl != nil {
		n.wg.Add(1)
		go n.crlWatchLoop()
	}

	<-n.ctx.Done()
	n.shutdown()
	return nil
}

func (n *Node) shutdown() {
	if !n.closed.CompareAndSwap(false, true) {
		return
	}
	n.cancel()
	n.closeListeners(n.listeners)
	n.mu.Lock()
	closing := make(map[*peerSession]bool)
	if n.parent != nil {
		closing[n.parent] = true
	}
	for _, ps := range n.children {
		if ps != nil {
			closing[ps] = true
		}
	}
	for _, group := range n.childPool {
		for _, ps := range group {
			if ps != nil {
				closing[ps] = true
			}
		}
	}
	for _, group := range n.parentPool {
		for _, ps := range group {
			if ps != nil {
				closing[ps] = true
			}
		}
	}
	n.parent = nil
	n.children = map[string]*peerSession{}
	n.childPool = map[string]map[int]*peerSession{}
	n.parentPool = map[string]map[int]*peerSession{}
	n.mu.Unlock()
	for ps := range closing {
		ps.close()
	}
	n.wg.Wait()
}

func (n *Node) closeListeners(lns []net.Listener) {
	for _, ln := range lns {
		if ln != nil {
			_ = ln.Close()
		}
	}
}

func (n *Node) openTimeout() time.Duration {
	if n.cfg.Limits.OpenTimeoutMs > 0 {
		return time.Duration(n.cfg.Limits.OpenTimeoutMs) * time.Millisecond
	}
	return time.Duration(config.DefaultOpenTimeoutMs) * time.Millisecond
}

func (n *Node) maxStreams() int64 {
	if n.cfg.Limits.MaxStreams > 0 {
		return int64(n.cfg.Limits.MaxStreams)
	}
	return int64(config.DefaultMaxStreams)
}

func (n *Node) hopLimit() int {
	if n.cfg.Limits.HopLimit > 0 {
		return n.cfg.Limits.HopLimit
	}
	return config.DefaultHopLimit
}

// ---- 监听与接入 ----

func (n *Node) acceptTunnelLoop(ln net.Listener) {
	defer n.wg.Done()
	for {
		raw, err := ln.Accept()
		if err != nil {
			if n.closed.Load() || n.ctx.Err() != nil {
				return
			}
			n.log.Warn("relay accept failed", "err", err)
			continue
		}
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.serveInbound(raw)
		}()
	}
}

func (n *Node) serveInbound(raw net.Conn) {
	conn := raw
	var peerCert *x509.Certificate
	if n.tlsServer != nil {
		tconn := tls.Server(raw, n.tlsServer)
		hctx, cancel := context.WithTimeout(n.ctx, n.openTimeout())
		err := tconn.HandshakeContext(hctx)
		cancel()
		if err != nil {
			n.log.Warn("relay inbound tls handshake failed", "remote", raw.RemoteAddr().String(), "err", err)
			_ = raw.Close()
			return
		}
		conn = tconn
		if state := tconn.ConnectionState(); len(state.PeerCertificates) > 0 {
			peerCert = state.PeerCertificates[0]
		}
	}
	hello, err := n.handshakeListener(conn)
	if err != nil {
		n.log.Warn("relay inbound handshake failed", "remote", conn.RemoteAddr().String(), "err", err)
		_ = conn.Close()
		return
	}
	peerID := strings.TrimSpace(hello.NodeID)
	priority := hello.Priority
	linkAddr := strings.TrimSpace(hello.LinkAddr)
	if linkAddr == "" {
		linkAddr = conn.RemoteAddr().String()
	}
	cfg := yamuxConfig(n.maxStreams())
	sess, err := yamux.Server(conn, cfg)
	if err != nil {
		n.log.Warn("relay inbound yamux failed", "peer", peerID, "err", err)
		_ = conn.Close()
		return
	}
	peerIsParent := strictAncestor(peerID, n.cfg.NodeID)
	n.log.Info("relay tunnel established", "peer", peerID, "addr", linkAddr, "priority", priority, "direction", directionLabel(peerIsParent))
	n.runSession(conn, sess, peerID, peerIsParent, peerCert, priority, linkAddr, hello.Failback)
}

func directionLabel(peerIsParent bool) string {
	if peerIsParent {
		return "upstream(parent)"
	}
	return "downstream(child)"
}

func yamuxConfig(maxStreams int64) *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = keepAliveInterval
	cfg.LogOutput = io.Discard
	// yamux 默认 AcceptBacklog=256：单会话突发并发打开流（1k 并发流压测）时
	// acceptCh 来不及排空会触发 "backlog exceeded" 并 RST 流。按 max_streams
	// 放大接收缓冲（至少 2048，留足单会话并发 stream 的突发余量）。
	backlog := maxStreams * 2
	if backlog < 2048 {
		backlog = 2048
	}
	if backlog > 65536 {
		backlog = 65536
	}
	cfg.AcceptBacklog = int(backlog)
	return cfg
}

func (n *Node) handshakeListener(conn net.Conn) (Hello, error) {
	_ = conn.SetDeadline(time.Now().Add(n.openTimeout()))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	var hello Hello
	if err := readFrame(conn, &hello); err != nil {
		return Hello{}, fmt.Errorf("read hello: %w", err)
	}
	if hello.V != ProtocolVersion {
		_ = writeFrame(conn, HelloAck{V: ProtocolVersion, OK: false, Error: "unsupported protocol version"})
		return Hello{}, fmt.Errorf("unsupported protocol version %d", hello.V)
	}
	peerID := strings.TrimSpace(hello.NodeID)
	if !strictAncestor(peerID, n.cfg.NodeID) && !strictAncestor(n.cfg.NodeID, peerID) {
		_ = writeFrame(conn, HelloAck{V: ProtocolVersion, OK: false, Error: "unrelated node prefix"})
		return Hello{}, fmt.Errorf("unrelated peer node_id %q", peerID)
	}
	if err := n.verifyPeerCertificate(conn, peerID); err != nil {
		_ = writeFrame(conn, HelloAck{V: ProtocolVersion, OK: false, Error: err.Error()})
		return Hello{}, fmt.Errorf("verify peer certificate: %w", err)
	}
	if err := writeFrame(conn, HelloAck{V: ProtocolVersion, OK: true, NodeID: n.cfg.NodeID}); err != nil {
		return Hello{}, fmt.Errorf("write hello ack: %w", err)
	}
	return hello, nil
}

func (n *Node) handshakeDialer(conn net.Conn, link config.Link) (string, error) {
	_ = conn.SetDeadline(time.Now().Add(n.openTimeout()))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	hello := Hello{V: ProtocolVersion, NodeID: n.cfg.NodeID, Role: "relay", Version: Version,
		Priority: link.Priority, LinkAddr: link.Addr, Failback: n.cfg.HA.Failback}
	if err := writeFrame(conn, hello); err != nil {
		return "", fmt.Errorf("write hello: %w", err)
	}
	var ack HelloAck
	if err := readFrame(conn, &ack); err != nil {
		return "", fmt.Errorf("read hello ack: %w", err)
	}
	if ack.V != ProtocolVersion || !ack.OK {
		return "", fmt.Errorf("handshake rejected: %s", ack.Error)
	}
	if link.PeerID != "" && ack.NodeID != link.PeerID {
		return "", fmt.Errorf("unexpected peer node_id %q (want %q)", ack.NodeID, link.PeerID)
	}
	if !strictAncestor(ack.NodeID, n.cfg.NodeID) && !strictAncestor(n.cfg.NodeID, ack.NodeID) {
		return "", fmt.Errorf("unrelated peer node_id %q", ack.NodeID)
	}
	expected := strings.TrimSpace(link.PeerID)
	if expected == "" {
		expected = strings.TrimSpace(ack.NodeID)
	}
	if err := n.verifyPeerCertificate(conn, expected); err != nil {
		return "", fmt.Errorf("verify peer certificate: %w", err)
	}
	return ack.NodeID, nil
}

// ---- 出站链路 ----

func (n *Node) dialLoop(link config.Link) {
	defer n.wg.Done()
	backoff := dialBackoffMin
	for {
		if n.ctx.Err() != nil {
			return
		}
		started := time.Now()
		err := n.runDialLink(link)
		if n.ctx.Err() != nil {
			return
		}
		if err != nil {
			n.dialFailures.Add(1)
			n.log.Warn("relay link down", "peer", link.PeerID, "addr", link.Addr, "err", err)
		} else {
			n.log.Info("relay link closed", "peer", link.PeerID, "addr", link.Addr)
		}
		if time.Since(started) > time.Minute {
			backoff = dialBackoffMin
		} else {
			backoff *= 2
			if backoff > dialBackoffMax {
				backoff = dialBackoffMax
			}
		}
		jitter := time.Duration(mrand.Int64N(int64(backoff/2) + 1))
		n.reconnects.Add(1)
		timer := time.NewTimer(backoff + jitter)
		select {
		case <-n.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (n *Node) runDialLink(link config.Link) error {
	dialCtx, cancel := context.WithTimeout(n.ctx, n.openTimeout())
	defer cancel()
	d := net.Dialer{Timeout: n.openTimeout(), KeepAlive: keepAliveInterval}
	raw, err := d.DialContext(dialCtx, "tcp", link.Addr)
	if err != nil {
		return err
	}
	conn := raw
	var peerCert *x509.Certificate
	if n.tlsBase != nil {
		tcfg := n.tlsBase.Clone()
		if tcfg.ServerName == "" {
			host, _, _ := net.SplitHostPort(link.Addr)
			tcfg.ServerName = host
		}
		tconn := tls.Client(raw, tcfg)
		if err := tconn.HandshakeContext(dialCtx); err != nil {
			_ = raw.Close()
			return fmt.Errorf("tls handshake: %w", err)
		}
		conn = tconn
		if state := tconn.ConnectionState(); len(state.PeerCertificates) > 0 {
			peerCert = state.PeerCertificates[0]
		}
	}
	peerID, err := n.handshakeDialer(conn, link)
	if err != nil {
		_ = conn.Close()
		return err
	}
	sess, err := yamux.Client(conn, yamuxConfig(n.maxStreams()))
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("yamux client: %w", err)
	}
	peerIsParent := strictAncestor(peerID, n.cfg.NodeID)
	n.log.Info("relay tunnel established", "peer", peerID, "addr", link.Addr, "priority", link.Priority, "direction", directionLabel(peerIsParent))
	n.runSession(conn, sess, peerID, peerIsParent, peerCert, link.Priority, link.Addr, n.cfg.HA.Failback)
	return nil
}

// ---- 会话生命周期 ----

func (n *Node) runSession(conn net.Conn, sess *yamux.Session, peerID string, peerIsParent bool, peerCert *x509.Certificate, priority int, addr string, failback bool) {
	ps := &peerSession{nodeID: peerID, sess: sess, conn: conn, peerCert: peerCert,
		isParent: peerIsParent, priority: priority, addr: addr, failback: failback, created: time.Now()}
	var old *peerSession
	if n.cfg.HA.Enabled {
		old = n.registerHASession(ps)
	} else if peerIsParent {
		n.mu.Lock()
		old = n.parent
		n.parent = ps
		n.mu.Unlock()
	} else {
		n.mu.Lock()
		old = n.children[peerID]
		n.children[peerID] = ps
		n.mu.Unlock()
	}
	if old != nil && old != ps {
		old.close()
	}
	defer func() {
		if n.cfg.HA.Enabled {
			n.unregisterHASession(ps)
		} else {
			n.mu.Lock()
			if peerIsParent {
				if n.parent == ps {
					n.parent = nil
				}
			} else if n.children[peerID] == ps {
				delete(n.children, peerID)
			}
			n.mu.Unlock()
		}
		ps.close()
		n.log.Info("relay tunnel closed", "peer", peerID, "addr", addr, "priority", priority, "direction", directionLabel(peerIsParent))
	}()

	// ctx 取消时关闭会话，唤醒 AcceptStream（shutdown 也会直接 close，双保险）。
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-n.ctx.Done():
			ps.close()
		case <-stopWatch:
		}
	}()

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}
		if peerIsParent {
			go n.handleStream(stream, peerID)
		} else {
			// 数据流只允许父节点向子节点打开；子节点反向开流一律拒绝。
			go n.rejectStream(stream)
		}
	}
}

// ---- 双上游主备会话池（manage-agent#104，仅 ha.enabled=true 使用）----

// registerHASession 把会话放入对应 HA 会话池并决定 active 会话；返回需要关闭的同优先级旧会话。
// 选择规则：priority 数值越小越优先；仅当无 active、active 已关闭或 failback=true 且新链路更优时切换。
func (n *Node) registerHASession(ps *peerSession) *peerSession {
	var oldToClose, prev, next *peerSession
	reason := ""
	active := false
	n.mu.Lock()
	if ps.isParent {
		group := n.parentPool[ps.nodeID]
		if group == nil {
			group = map[int]*peerSession{}
			n.parentPool[ps.nodeID] = group
		}
		oldSame := group[ps.priority]
		group[ps.priority] = ps
		if oldSame != nil && oldSame != ps {
			oldToClose = oldSame
		}
		cur := n.parent
		switch {
		case cur == oldSame:
			n.parent = ps
			prev, next, reason = cur, ps, "active_closed"
			active = true
		case cur == nil || cur.sess.IsClosed():
			n.parent = ps
			if cur != nil && cur != ps {
				prev, next, reason = cur, ps, "active_closed"
			}
			active = true
		case ps.priority < cur.priority && (ps.failback || !n.parentFailedOver[ps.nodeID]):
			n.parent = ps
			prev, next = cur, ps
			if ps.failback {
				reason = "failback"
			} else {
				reason = "primary_ready"
			}
			active = true
		}
	} else {
		group := n.childPool[ps.nodeID]
		if group == nil {
			group = map[int]*peerSession{}
			n.childPool[ps.nodeID] = group
		}
		oldSame := group[ps.priority]
		group[ps.priority] = ps
		if oldSame != nil && oldSame != ps {
			oldToClose = oldSame
		}
		cur := n.children[ps.nodeID]
		switch {
		case cur == oldSame:
			n.children[ps.nodeID] = ps
			prev, next, reason = cur, ps, "active_closed"
			active = true
		case cur == nil || cur.sess.IsClosed():
			n.children[ps.nodeID] = ps
			if cur != nil && cur != ps {
				prev, next, reason = cur, ps, "active_closed"
			}
			active = true
		case ps.priority < cur.priority && (ps.failback || !n.childFailedOver[ps.nodeID]):
			n.children[ps.nodeID] = ps
			prev, next = cur, ps
			if ps.failback {
				reason = "failback"
			} else {
				reason = "primary_ready"
			}
			active = true
		}
	}
	n.mu.Unlock()
	if prev != nil && next != nil && prev != next {
		// 初始主链路收敛（primary_ready）不计入 failovers_total，只记录 active 选择日志。
		if reason != "primary_ready" {
			n.failovers.Add(1)
		}
		n.logSessionSwitch(ps, prev, next, reason)
	}
	if !active {
		role := "child"
		if ps.isParent {
			role = "uplink"
		}
		n.log.Info("relay session standby", "role", role, "peer", ps.nodeID, "priority", ps.priority, "addr", ps.addr)
	}
	return oldToClose
}

// unregisterHASession 从 HA 会话池摘除会话；active 关闭时立即提升优先级最优的存活备链路。
func (n *Node) unregisterHASession(ps *peerSession) {
	var prev, next *peerSession
	n.mu.Lock()
	if ps.isParent {
		if group := n.parentPool[ps.nodeID]; group != nil {
			if group[ps.priority] == ps {
				delete(group, ps.priority)
			}
			if len(group) == 0 {
				delete(n.parentPool, ps.nodeID)
			}
		}
		if n.parent == ps {
			prev = ps
			next = n.bestParentLocked()
			n.parent = next
			if next != nil {
				n.parentFailedOver[ps.nodeID] = true
			}
		}
		if len(n.parentPool) == 0 {
			n.parentFailedOver = make(map[string]bool)
		}
	} else {
		if group := n.childPool[ps.nodeID]; group != nil {
			if group[ps.priority] == ps {
				delete(group, ps.priority)
			}
			if len(group) == 0 {
				delete(n.childPool, ps.nodeID)
			}
		}
		if n.children[ps.nodeID] == ps {
			prev = ps
			next = n.bestChildLocked(ps.nodeID)
			if next != nil {
				n.children[ps.nodeID] = next
				n.childFailedOver[ps.nodeID] = true
			} else {
				delete(n.children, ps.nodeID)
				delete(n.childFailedOver, ps.nodeID)
			}
		}
	}
	n.mu.Unlock()
	if prev != nil && next != nil && prev != next {
		n.failovers.Add(1)
		n.logSessionSwitch(ps, prev, next, "active_closed")
	}
}

func (n *Node) bestParentLocked() *peerSession {
	var best *peerSession
	for _, group := range n.parentPool {
		for _, ps := range group {
			if ps == nil || ps.sess.IsClosed() {
				continue
			}
			if best == nil || ps.priority < best.priority {
				best = ps
			}
		}
	}
	return best
}

func (n *Node) bestChildLocked(peerID string) *peerSession {
	var best *peerSession
	for _, ps := range n.childPool[peerID] {
		if ps == nil || ps.sess.IsClosed() {
			continue
		}
		if best == nil || ps.priority < best.priority {
			best = ps
		}
	}
	return best
}

// logSessionSwitch 输出结构化切换日志：记录角色、对端、原因、切换前后 priority/addr 与累计切换次数。
func (n *Node) logSessionSwitch(ps, from, to *peerSession, reason string) {
	role := "child"
	if ps.isParent {
		role = "uplink"
	}
	attrs := []any{
		"role", role, "peer", ps.nodeID, "reason", reason,
		"from_priority", from.priority, "from_addr", from.addr,
		"to_priority", to.priority, "to_addr", to.addr,
		"failovers_total", n.failovers.Load(),
	}
	if reason == "primary_ready" {
		n.log.Info("relay session primary selected", attrs...)
		return
	}
	if reason == "failback" {
		n.log.Info("relay session failover", attrs...)
		return
	}
	n.log.Warn("relay session failover", attrs...)
}

// crlWatchLoop 周期复查既有会话的对端证书：对端证书被吊销或 CRL 不可用/
// 过期时主动断开会话（fail-closed），迫使对端用当前证书重新握手。
func (n *Node) crlWatchLoop() {
	defer n.wg.Done()
	ticker := time.NewTicker(crlWatchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
			n.enforcePeerCRL()
		}
	}
}

func (n *Node) enforcePeerCRL() {
	if n.crl == nil {
		return
	}
	rl, err := n.crl.snapshot()
	type sessionEntry struct {
		peerID string
		ps     *peerSession
		cert   *x509.Certificate
	}
	n.mu.Lock()
	seen := make(map[*peerSession]bool)
	sessions := make([]sessionEntry, 0, len(n.children)+1)
	add := func(id string, ps *peerSession) {
		if ps == nil || seen[ps] {
			return
		}
		seen[ps] = true
		sessions = append(sessions, sessionEntry{peerID: id, ps: ps, cert: ps.peerCert})
	}
	if n.parent != nil {
		add(n.parent.nodeID, n.parent)
	}
	for id, ps := range n.children {
		add(id, ps)
	}
	for id, group := range n.childPool {
		for _, ps := range group {
			add(id, ps)
		}
	}
	for id, group := range n.parentPool {
		for _, ps := range group {
			add(id, ps)
		}
	}
	n.mu.Unlock()
	if err != nil {
		n.log.Warn("relay CRL unavailable; closing peer sessions", "err", err)
		for _, s := range sessions {
			s.ps.close()
		}
		return
	}
	for _, s := range sessions {
		if s.cert == nil || s.ps.sess.IsClosed() {
			continue
		}
		if crlHasSerial(rl, s.cert.SerialNumber) {
			n.log.Warn("relay closing session with revoked peer certificate",
				"peer", s.peerID, "serial", s.cert.SerialNumber.Text(16))
			s.ps.close()
		}
	}
}

func (n *Node) rejectStream(stream *yamux.Stream) {
	defer stream.Close()
	n.recordOpenResult(ErrCodeDenied)
	_ = stream.SetWriteDeadline(time.Now().Add(n.openTimeout()))
	_ = writeFrame(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: ErrCodeDenied,
		Message: "data streams may only be opened from parent to child"})
}

// matchChild 是非 HA 默认路径的零分配路由查询：返回最长前缀匹配的 active 子会话。
func (n *Node) matchChild(target string) *peerSession {
	n.mu.Lock()
	defer n.mu.Unlock()
	var best *peerSession
	for id, ps := range n.children {
		if ps == nil || ps.sess.IsClosed() {
			delete(n.children, id)
			continue
		}
		if !IsPrefix(id, target) {
			continue
		}
		if best == nil || len(id) > len(best.nodeID) {
			best = ps
		}
	}
	return best
}

// openChildStream 打开下一跳 stream：默认非 HA 路径直接匹配 active 子会话（无候选切片分配）；
// HA 开启时按 active + priority 备链路候选顺序回退。返回 (stream, found)，found=false 表示无路由。
func (n *Node) openChildStream(target string, timeout time.Duration) (*yamux.Stream, bool) {
	if !n.cfg.HA.Enabled {
		child := n.matchChild(target)
		if child == nil {
			return nil, false
		}
		stream, err := openStreamTimeout(child.sess, timeout)
		if err != nil {
			return nil, true
		}
		return stream, true
	}
	candidates := n.matchChildCandidates(target)
	if len(candidates) == 0 {
		return nil, false
	}
	for _, child := range candidates {
		if child == nil || child.sess.IsClosed() {
			continue
		}
		stream, err := openStreamTimeout(child.sess, timeout)
		if err == nil {
			return stream, true
		}
	}
	return nil, true
}

// matchChildCandidates 返回匹配目标前缀的子节点候选会话：active 在前，HA 备链路按 priority
// 升序随后（主链路关闭/打开失败时可立即用备链路接管）；无可用路由返回 nil。
func (n *Node) matchChildCandidates(target string) []*peerSession {
	n.mu.Lock()
	defer n.mu.Unlock()
	bestID := ""
	for id, active := range n.children {
		if !IsPrefix(id, target) {
			continue
		}
		live := active != nil && !active.sess.IsClosed()
		if !live && n.cfg.HA.Enabled {
			for _, ps := range n.childPool[id] {
				if ps != nil && !ps.sess.IsClosed() {
					live = true
					break
				}
			}
		}
		if !live {
			continue
		}
		if bestID == "" || len(id) > len(bestID) {
			bestID = id
		}
	}
	if bestID == "" {
		return nil
	}
	active := n.children[bestID]
	out := make([]*peerSession, 0, 2)
	if active != nil && !active.sess.IsClosed() {
		out = append(out, active)
	}
	if n.cfg.HA.Enabled {
		var standby []*peerSession
		for _, ps := range n.childPool[bestID] {
			if ps != nil && ps != active && !ps.sess.IsClosed() {
				standby = append(standby, ps)
			}
		}
		sort.Slice(standby, func(i, j int) bool { return standby[i].priority < standby[j].priority })
		out = append(out, standby...)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ---- 数据流处理 ----

func (n *Node) handleStream(stream *yamux.Stream, fromPeer string) {
	defer stream.Close()
	n.streamsTotal.Add(1)
	active := n.activeStreams.Add(1)
	defer n.activeStreams.Add(-1)

	_ = stream.SetReadDeadline(time.Now().Add(n.openTimeout()))
	var req OpenRequest
	if err := readFrame(stream, &req); err != nil {
		n.recordOpenResult(ErrCodeBadRequest)
		return
	}
	reject := func(code, message string) {
		n.recordOpenResult(code)
		n.logOpenRejected(code, req, message)
		_ = n.writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: code, Message: message})
	}
	if active > n.maxStreams() {
		reject(ErrCodeBusy, "relay stream limit reached")
		return
	}
	if req.V != ProtocolVersion {
		reject(ErrCodeBadRequest, fmt.Sprintf("unsupported version %d", req.V))
		return
	}
	if req.Deadline > 0 && time.Now().UnixMilli() > req.Deadline {
		reject(ErrCodeDeadline, "request deadline exceeded")
		return
	}
	if req.Hops <= 0 {
		reject(ErrCodeLoop, "hop limit exceeded")
		return
	}
	if strings.TrimSpace(req.Target) == "" || strings.TrimSpace(req.Service) == "" {
		reject(ErrCodeBadRequest, "target and service are required")
		return
	}
	if err := n.authorizeOpen(req.Origin, req.Target, req.Service); err != nil {
		reject(normalizeOpenResultCode(CodeOf(err)), err.Error())
		return
	}

	if req.Target == n.cfg.NodeID {
		_ = stream.SetReadDeadline(time.Time{})
		if code := n.handleLocal(stream, req); code != OpenResultOK {
			n.recordOpenResult(code)
		}
		return
	}
	if code := n.forwardStream(stream, req); code != OpenResultOK {
		n.recordOpenResult(code)
	}
}

func (n *Node) forwardStream(stream *yamux.Stream, req OpenRequest) string {
	reject := func(code, message string) string {
		n.logOpenRejected(code, req, message)
		_ = n.writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: code, Message: message})
		return code
	}
	openTimeout := n.openTimeout()
	childStream, found := n.openChildStream(req.Target, openTimeout)
	if !found {
		return reject(ErrCodeNoRoute, fmt.Sprintf("no route to %s", req.Target))
	}
	if childStream == nil {
		return reject(ErrCodeUnreachable, "next hop tunnel closed")
	}
	defer childStream.Close()
	_ = childStream.SetDeadline(time.Now().Add(openTimeout))
	req.Hops--
	if err := writeFrame(childStream, req); err != nil {
		return reject(ErrCodeUnreachable, "write next hop failed")
	}
	var resp OpenResponse
	if err := readFrame(childStream, &resp); err != nil {
		return reject(ErrCodeUnreachable, "next hop did not respond")
	}
	_ = childStream.SetDeadline(time.Time{})
	if !resp.OK {
		code := normalizeOpenResultCode(resp.Error)
		n.logOpenRejected(code, req, resp.Message)
		_ = n.writeResponse(stream, resp)
		return code
	}
	_ = stream.SetReadDeadline(time.Time{})
	if err := n.writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: true}); err != nil {
		n.logOpenRejected(ErrCodeUnreachable, req, "write open response failed")
		return ErrCodeUnreachable
	}
	// OPEN 成功在应答 OK 时即计数（不能等长连接 stream 关闭才记，否则会延迟/漏算）。
	n.recordOpenResult(OpenResultOK)
	n.pipe(n.countConn(stream), n.countConn(childStream))
	return OpenResultOK
}

func (n *Node) handleLocal(stream *yamux.Stream, req OpenRequest) string {
	reject := func(code, message string) string {
		n.logOpenRejected(code, req, message)
		_ = n.writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: code, Message: message})
		return code
	}
	expose, ok := n.findExpose(req.Service)
	if !ok {
		return reject(ErrCodeDenied, fmt.Sprintf("service %q is not exposed on %s", req.Service, n.cfg.NodeID))
	}
	if !allowOrigin(expose.AllowFrom, req.Origin) {
		return reject(ErrCodeDenied, fmt.Sprintf("origin %q is not allowed to reach service %q", req.Origin, req.Service))
	}
	// 端到端加密必须两端同时声明：入口 e2e 与端点 expose.e2e 不一致时明确拒绝，
	// 不回退明文（manage-agent#103）。
	if req.E2E != expose.E2E {
		if req.E2E {
			return reject(ErrCodeDenied, fmt.Sprintf("service %q does not enable e2e", req.Service))
		}
		return reject(ErrCodeDenied, fmt.Sprintf("service %q requires e2e", req.Service))
	}
	if req.E2E && n.e2eServer == nil {
		return reject(ErrCodeE2EFailed, fmt.Sprintf("e2e is not configured on %s", n.cfg.NodeID))
	}
	d := net.Dialer{Timeout: n.openTimeout(), KeepAlive: keepAliveInterval}
	conn, err := d.DialContext(n.ctx, "tcp", expose.Addr)
	if err != nil {
		return reject(ErrCodeUnreachable, fmt.Sprintf("dial local service %s failed: %v", expose.Addr, err))
	}
	defer conn.Close()
	if err := n.writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: true}); err != nil {
		n.logOpenRejected(ErrCodeUnreachable, req, "write open response failed")
		return ErrCodeUnreachable
	}
	if req.E2E {
		// OPEN 应答 OK 之后在 stream 内做内层 TLS 1.3 握手（D 作为服务端）；
		// 握手失败返回 e2e_failed 并关闭流，绝不降级明文。
		tlsConn := tls.Server(stream, n.e2eServer)
		_ = stream.SetDeadline(time.Now().Add(n.openTimeout()))
		ctx := n.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		hctx, cancel := context.WithTimeout(ctx, n.openTimeout())
		hsErr := tlsConn.HandshakeContext(hctx)
		cancel()
		_ = stream.SetDeadline(time.Time{})
		if hsErr != nil {
			n.logOpenRejected(ErrCodeE2EFailed, req, "e2e inner tls handshake failed: "+hsErr.Error())
			return ErrCodeE2EFailed
		}
		n.recordOpenResult(OpenResultOK)
		n.pipe(n.countConn(tlsConn), conn)
		return OpenResultOK
	}
	n.recordOpenResult(OpenResultOK)
	n.pipe(n.countConn(stream), conn)
	return OpenResultOK
}

func (n *Node) findExpose(name string) (config.Expose, bool) {
	name = strings.TrimSpace(name)
	for _, e := range n.cfg.Expose {
		if strings.TrimSpace(e.Name) == name {
			return e, true
		}
	}
	return config.Expose{}, false
}

// allowOrigin 检查来源节点是否在 allow_from 白名单内（前缀匹配）。
// 白名单为空 = 允许任意已认证节点。
func allowOrigin(allowed []string, origin string) bool {
	if len(allowed) == 0 {
		return true
	}
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return false
	}
	for _, prefix := range allowed {
		if IsPrefix(strings.TrimSpace(prefix), origin) {
			return true
		}
	}
	return false
}

// ---- 入口 Dial API ----

// DialOptions 是 DialWithOptions 的可选行为（默认零值 = 现有明文流路径）。
type DialOptions struct {
	// E2E 要求本条流使用 A↔D 内层 TLS 1.3 加密（入口 ingress.e2e=true 时透传）。
	E2E bool
}

// Dial 通过中继网络向 target 节点的 service 建立一条字节流连接。
// 返回的 net.Conn 关闭即结束会话；失败返回 *RelayError（CodeOf 取错误码）。
func (n *Node) Dial(ctx context.Context, target, service string) (net.Conn, error) {
	return n.DialWithOptions(ctx, target, service, DialOptions{})
}

// DialWithOptions 与 Dial 相同，可显式启用端到端内层加密（manage-agent#103）。
func (n *Node) DialWithOptions(ctx context.Context, target, service string, opts DialOptions) (net.Conn, error) {
	start := time.Now()
	traceID := newTraceID()
	origin := n.cfg.NodeID
	target = strings.TrimSpace(target)
	service = strings.TrimSpace(service)
	baseReq := OpenRequest{Target: target, Service: service, TraceID: traceID, Origin: origin, E2E: opts.E2E}
	recordFailure := func(code, message string, req OpenRequest) (net.Conn, error) {
		code = normalizeOpenResultCode(code)
		n.recordOpenResult(code)
		n.logOpenRejected(code, req, message)
		n.emitOpenAudit(OpenAuditEvent{
			TraceID: req.TraceID, NodeID: origin, Origin: req.Origin, Target: req.Target, Service: req.Service,
			Result: code, DurationMs: time.Since(start).Milliseconds(),
			ObservedAt: start.UTC().Format(time.RFC3339Nano),
		})
		return nil, &RelayError{Code: code, Message: message}
	}
	if n.closed.Load() {
		return recordFailure(ErrCodeUnreachable, "relay node is closed", baseReq)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if target == "" || service == "" {
		return recordFailure(ErrCodeBadRequest, "target and service are required", baseReq)
	}
	if opts.E2E {
		if !n.cfg.E2E.Enabled || n.e2eClientBase == nil {
			return recordFailure(ErrCodeE2EFailed, "e2e is not enabled on ingress node", baseReq)
		}
		if target == n.cfg.NodeID {
			return recordFailure(ErrCodeE2EFailed, "e2e requires a remote target", baseReq)
		}
	}
	if err := n.authorizeOpen(origin, target, service); err != nil {
		return recordFailure(CodeOf(err), err.Error(), baseReq)
	}
	auditEvent := OpenAuditEvent{
		TraceID: traceID, NodeID: origin, Origin: origin, Target: target, Service: service,
		ObservedAt: start.UTC().Format(time.RFC3339Nano),
	}
	if target == n.cfg.NodeID {
		conn, err := n.dialLocal(ctx, service)
		if err != nil {
			return recordFailure(CodeOf(err), err.Error(), baseReq)
		}
		n.recordOpenResult(OpenResultOK)
		return n.wrapAuditConn(n.countConn(conn), auditEvent, start), nil
	}
	openTimeout := n.openTimeout()
	stream, found := n.openChildStream(target, openTimeout)
	if !found {
		return recordFailure(ErrCodeNoRoute, fmt.Sprintf("no route to %s", target), baseReq)
	}
	if stream == nil {
		return recordFailure(ErrCodeUnreachable, "next hop tunnel closed", baseReq)
	}
	req := OpenRequest{
		V:       ProtocolVersion,
		Target:  target,
		Service: service,
		TraceID: traceID,
		Origin:  origin,
		Hops:    n.hopLimit(),
		E2E:     opts.E2E,
	}
	if deadline, ok := ctx.Deadline(); ok {
		req.Deadline = deadline.UnixMilli()
	}
	stopCancel := make(chan struct{})
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = stream.Close()
			case <-stopCancel:
			}
		}()
	}
	deadline := time.Now().Add(openTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = stream.SetDeadline(deadline)
	if err := writeFrame(stream, req); err != nil {
		close(stopCancel)
		_ = stream.Close()
		return recordFailure(ErrCodeUnreachable, fmt.Sprintf("write open request: %v", err), req)
	}
	var resp OpenResponse
	if err := readFrame(stream, &resp); err != nil {
		close(stopCancel)
		_ = stream.Close()
		if ctx.Err() != nil {
			return recordFailure(ErrCodeDeadline, ctx.Err().Error(), req)
		}
		return recordFailure(ErrCodeUnreachable, fmt.Sprintf("open response: %v", err), req)
	}
	close(stopCancel)
	_ = stream.SetDeadline(time.Time{})
	if !resp.OK {
		_ = stream.Close()
		code := normalizeOpenResultCode(resp.Error)
		return recordFailure(code, resp.Message, req)
	}
	if opts.E2E {
		// OPEN 应答 OK 之后在 stream 内做内层 TLS 1.3 握手（A 作为客户端）；
		// 失败返回明确错误码 e2e_failed，不降级明文。
		tlsConn := tls.Client(stream, n.e2eClientBase.Clone())
		handshakeDeadline := time.Now().Add(openTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(handshakeDeadline) {
			handshakeDeadline = d
		}
		hctx, cancel := context.WithDeadline(ctx, handshakeDeadline)
		_ = stream.SetDeadline(handshakeDeadline)
		hsErr := tlsConn.HandshakeContext(hctx)
		cancel()
		if hsErr != nil {
			_ = stream.Close()
			return recordFailure(ErrCodeE2EFailed, "e2e inner tls handshake failed: "+hsErr.Error(), req)
		}
		_ = tlsConn.SetDeadline(time.Time{})
		n.recordOpenResult(OpenResultOK)
		return n.wrapAuditConn(n.countConn(tlsConn), auditEvent, start), nil
	}
	n.recordOpenResult(OpenResultOK)
	return n.wrapAuditConn(n.countConn(stream), auditEvent, start), nil
}

func (n *Node) dialLocal(ctx context.Context, service string) (net.Conn, error) {
	expose, ok := n.findExpose(service)
	if !ok {
		return nil, &RelayError{Code: ErrCodeDenied, Message: fmt.Sprintf("service %q is not exposed", service)}
	}
	if !allowOrigin(expose.AllowFrom, n.cfg.NodeID) {
		return nil, &RelayError{Code: ErrCodeDenied, Message: fmt.Sprintf("origin %q is not allowed", n.cfg.NodeID)}
	}
	d := net.Dialer{Timeout: n.openTimeout(), KeepAlive: keepAliveInterval}
	conn, err := d.DialContext(ctx, "tcp", expose.Addr)
	if err != nil {
		return nil, &RelayError{Code: ErrCodeUnreachable, Message: err.Error()}
	}
	return conn, nil
}

// ---- 入口本地端口转发 ----

func (n *Node) acceptIngressLoop(ln net.Listener, ing config.Ingress) {
	defer n.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if n.closed.Load() || n.ctx.Err() != nil {
				return
			}
			n.log.Warn("relay ingress accept failed", "err", err)
			continue
		}
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.serveIngressConn(conn, ing)
		}()
	}
}

func (n *Node) serveIngressConn(conn net.Conn, ing config.Ingress) {
	defer conn.Close()
	targetConn, err := n.DialWithOptions(n.ctx, ing.Target, ing.Service, DialOptions{E2E: ing.E2E})
	if err != nil {
		n.log.Warn("relay ingress dial failed", "target", ing.Target, "service", ing.Service, "err", err)
		return
	}
	defer targetConn.Close()
	n.pipe(conn, targetConn)
}

// ---- 工具 ----

// writeResponse 写 OPEN 应答/拒绝帧，写阻塞上限统一收口到节点 open_timeout（manage-agent#105）。
func (n *Node) writeResponse(w io.Writer, resp OpenResponse) error {
	deadline := time.Now().Add(n.openTimeout())
	if conn, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = conn.SetWriteDeadline(deadline)
	}
	err := writeFrame(w, resp)
	if conn, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = conn.SetWriteDeadline(time.Time{})
	}
	return err
}

// openStreamTimeout 带超时的 yamux OpenStream（会话半死时避免无限阻塞）。
func openStreamTimeout(sess *yamux.Session, timeout time.Duration) (*yamux.Stream, error) {
	if sess.IsClosed() {
		return nil, fmt.Errorf("session closed")
	}
	type result struct {
		stream *yamux.Stream
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		stream, err := sess.OpenStream()
		ch <- result{stream: stream, err: err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.stream, r.err
	case <-timer.C:
		go func() {
			if r := <-ch; r.stream != nil {
				_ = r.stream.Close()
			}
		}()
		return nil, fmt.Errorf("open stream timeout")
	}
}

// pipe 双向拷贝并在单向结束后半关闭写端（yamux Stream 的 Close 即本地半关闭，
// TCPConn 通过 CloseWrite 半关闭），两端都结束后关闭连接释放资源。
// pipeBufPool 复用双向 copy 的 32KB 缓冲：每条 stream 原 io.Copy 各自分配 2x32KB，
// 1k 并发流会产生约 64MB 瞬时分配；池化后显著降低 GC 压力且不改转发语义。
var pipeBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 32*1024)
		return &buf
	},
}

func pipe(a, b io.ReadWriteCloser) {
	bufA := pipeBufPool.Get().(*[]byte)
	bufB := pipeBufPool.Get().(*[]byte)
	defer pipeBufPool.Put(bufA)
	defer pipeBufPool.Put(bufB)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.CopyBuffer(a, b, *bufA)
		closeWrite(a)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.CopyBuffer(b, a, *bufB)
		closeWrite(b)
	}()
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

func closeWrite(c io.Closer) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	// yamux.Stream 的 Close 只禁止本地继续写（半关闭），读方向继续可用。
	_ = c.Close()
}

func newTraceID() string {
	var buf [8]byte
	if _, err := cryptorand.Read(buf[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}

func (n *Node) recordOpenResult(code string) {
	code = normalizeOpenResultCode(code)
	if idx := openResultIndex(code); idx >= 0 {
		n.openResults[idx].Add(1)
	}
}

// logOpenRejected 记录 OPEN 拒绝/失败的结构化日志（字段有界截断 + 每秒采样限流）。
func (n *Node) logOpenRejected(code string, req OpenRequest, message string) {
	if !n.allowOpenLog() {
		return
	}
	n.log.Warn("relay open rejected",
		"result", code,
		"trace_id", truncateLogField(req.TraceID),
		"origin", truncateLogField(req.Origin),
		"target", truncateLogField(req.Target),
		"service", truncateLogField(req.Service),
		"message", truncateLogField(message),
	)
}

func (n *Node) allowOpenLog() bool {
	n.logMu.Lock()
	defer n.logMu.Unlock()
	now := time.Now()
	if n.logWindow.IsZero() || now.Sub(n.logWindow) >= time.Second {
		n.logWindow = now
		n.logCount = 0
	}
	if n.logCount >= logSamplePerSecond {
		return false
	}
	n.logCount++
	return true
}

func truncateLogField(s string) string {
	if len(s) <= logFieldLimit {
		return s
	}
	cut := logFieldLimit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// countingConn 在隧道 stream 的读/写路径上累计字节数：读入计入 bytes_rx，写出计入 bytes_tx。
type countingConn struct {
	net.Conn
	node *Node
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.node.bytesRx.Add(int64(n))
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.node.bytesTx.Add(int64(n))
	}
	return n, err
}

func (c *countingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func (n *Node) countConn(conn net.Conn) net.Conn {
	return &countingConn{Conn: conn, node: n}
}

// Stats 返回节点运行态快照。
func (n *Node) Stats() Stats {
	n.mu.Lock()
	children := len(n.children)
	hasParent := n.parent != nil
	activePriority := -1
	activeAddr := ""
	if n.parent != nil && n.cfg.HA.Enabled {
		activePriority = n.parent.priority
		activeAddr = n.parent.addr
	}
	childSessions, parentSessions := children, 0
	if hasParent {
		parentSessions = 1
	}
	if n.cfg.HA.Enabled {
		childSessions, parentSessions = 0, 0
		for _, group := range n.childPool {
			for _, ps := range group {
				if ps != nil && !ps.sess.IsClosed() {
					childSessions++
				}
			}
		}
		for _, group := range n.parentPool {
			for _, ps := range group {
				if ps != nil && !ps.sess.IsClosed() {
					parentSessions++
				}
			}
		}
	}
	n.mu.Unlock()
	results := make(map[string]int64, openResultCount)
	for i, code := range openResultCodes {
		results[code] = n.openResults[i].Load()
	}
	return Stats{
		NodeID:               n.cfg.NodeID,
		Children:             children,
		HasParent:            hasParent,
		ChildSessions:        childSessions,
		ParentSessions:       parentSessions,
		ActiveStreams:        n.activeStreams.Load(),
		StreamsTotal:         n.streamsTotal.Load(),
		DialFailures:         n.dialFailures.Load(),
		Reconnects:           n.reconnects.Load(),
		ThrottleEvents:       n.throttleEvents.Load(),
		IdleTimeouts:         n.idleTimeouts.Load(),
		BytesRx:              n.bytesRx.Load(),
		BytesTx:              n.bytesTx.Load(),
		OpenResults:          results,
		Failovers:            n.failovers.Load(),
		ActiveUplinkPriority: activePriority,
		ActiveUplinkAddr:     activeAddr,
	}
}

// ErrDisabled 是 relay.enabled=false 时构造节点的错误哨兵。
var ErrDisabled = errors.New("relay is disabled")

// IsRelayError 报告 err 是否为带错误码的中继错误。
func IsRelayError(err error) bool {
	var re *RelayError
	return errors.As(err, &re)
}
