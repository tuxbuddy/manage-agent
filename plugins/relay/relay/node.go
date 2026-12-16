package relay

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
)

// Version 是节点实现版本（握手携带，便于排障）。
const Version = "relay/1.0.0"

const (
	keepAliveInterval = 15 * time.Second
	dialBackoffMin    = 1 * time.Second
	dialBackoffMax    = 30 * time.Second
)

// Node 是一个中继节点实例（入口/中继/端点三种角色同一实现）。
type Node struct {
	cfg config.Config
	log *slog.Logger

	// tlsServer 仅监听器使用；tlsBase 是出站 dial 的模板（按对端地址克隆）。
	tlsServer *tls.Config
	tlsBase   *tls.Config

	ctx    context.Context
	cancel context.CancelFunc

	wg        sync.WaitGroup
	listeners []net.Listener
	closed    atomic.Bool

	mu       sync.Mutex
	children map[string]*peerSession
	parent   *peerSession

	activeStreams atomic.Int64
	streamsTotal  atomic.Int64
	dialFailures  atomic.Int64
	reconnects    atomic.Int64
}

type peerSession struct {
	nodeID    string
	sess      *yamux.Session
	conn      net.Conn
	isParent  bool
	created   time.Time
	closeOnce sync.Once
}

func (p *peerSession) close() {
	p.closeOnce.Do(func() {
		_ = p.sess.Close()
		_ = p.conn.Close()
	})
}

// Stats 是节点运行态只读快照（测试与日志用）。
type Stats struct {
	NodeID        string
	Children      int
	HasParent     bool
	ActiveStreams int64
	StreamsTotal  int64
	DialFailures  int64
	Reconnects    int64
}

// New 构造节点并校验配置/TLS 材料（不监听、不拨号，Run 才启动）。
func New(cfg config.Config, log *slog.Logger) (*Node, error) {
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
		cfg:      cfg,
		log:      log.With("node_id", cfg.NodeID),
		children: make(map[string]*peerSession),
	}
	if cfg.TLS.EnabledForUse() {
		if err := n.initTLS(); err != nil {
			return nil, err
		}
	} else {
		n.log.Warn("relay TLS is not configured: tunnel traffic is plaintext (configure tls.ca_file/cert_file/key_file for mTLS)")
	}
	return n, nil
}

func (n *Node) initTLS() error {
	cert, err := tls.LoadX509KeyPair(n.cfg.TLS.CertFile, n.cfg.TLS.KeyFile)
	if err != nil {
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
	n.tlsServer = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	n.tlsBase = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   n.cfg.TLS.ServerName,
	}
	return nil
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
	parent := n.parent
	n.parent = nil
	children := make([]*peerSession, 0, len(n.children))
	for _, ps := range n.children {
		children = append(children, ps)
	}
	n.children = map[string]*peerSession{}
	n.mu.Unlock()
	if parent != nil {
		parent.close()
	}
	for _, ps := range children {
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
	}
	peerID, err := n.handshakeListener(conn)
	if err != nil {
		n.log.Warn("relay inbound handshake failed", "remote", conn.RemoteAddr().String(), "err", err)
		_ = conn.Close()
		return
	}
	cfg := yamuxConfig()
	sess, err := yamux.Server(conn, cfg)
	if err != nil {
		n.log.Warn("relay inbound yamux failed", "peer", peerID, "err", err)
		_ = conn.Close()
		return
	}
	peerIsParent := strictAncestor(peerID, n.cfg.NodeID)
	n.log.Info("relay tunnel established", "peer", peerID, "direction", directionLabel(peerIsParent))
	n.runSession(conn, sess, peerID, peerIsParent)
}

func directionLabel(peerIsParent bool) string {
	if peerIsParent {
		return "upstream(parent)"
	}
	return "downstream(child)"
}

func yamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = keepAliveInterval
	cfg.LogOutput = io.Discard
	return cfg
}

func (n *Node) handshakeListener(conn net.Conn) (string, error) {
	_ = conn.SetDeadline(time.Now().Add(n.openTimeout()))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	var hello Hello
	if err := readFrame(conn, &hello); err != nil {
		return "", fmt.Errorf("read hello: %w", err)
	}
	if hello.V != ProtocolVersion {
		_ = writeFrame(conn, HelloAck{V: ProtocolVersion, OK: false, Error: "unsupported protocol version"})
		return "", fmt.Errorf("unsupported protocol version %d", hello.V)
	}
	peerID := strings.TrimSpace(hello.NodeID)
	if !strictAncestor(peerID, n.cfg.NodeID) && !strictAncestor(n.cfg.NodeID, peerID) {
		_ = writeFrame(conn, HelloAck{V: ProtocolVersion, OK: false, Error: "unrelated node prefix"})
		return "", fmt.Errorf("unrelated peer node_id %q", peerID)
	}
	if err := writeFrame(conn, HelloAck{V: ProtocolVersion, OK: true, NodeID: n.cfg.NodeID}); err != nil {
		return "", fmt.Errorf("write hello ack: %w", err)
	}
	return peerID, nil
}

func (n *Node) handshakeDialer(conn net.Conn, link config.Link) (string, error) {
	_ = conn.SetDeadline(time.Now().Add(n.openTimeout()))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	hello := Hello{V: ProtocolVersion, NodeID: n.cfg.NodeID, Role: "relay", Version: Version}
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
	}
	peerID, err := n.handshakeDialer(conn, link)
	if err != nil {
		_ = conn.Close()
		return err
	}
	sess, err := yamux.Client(conn, yamuxConfig())
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("yamux client: %w", err)
	}
	peerIsParent := strictAncestor(peerID, n.cfg.NodeID)
	n.log.Info("relay tunnel established", "peer", peerID, "addr", link.Addr, "direction", directionLabel(peerIsParent))
	n.runSession(conn, sess, peerID, peerIsParent)
	return nil
}

// ---- 会话生命周期 ----

func (n *Node) runSession(conn net.Conn, sess *yamux.Session, peerID string, peerIsParent bool) {
	ps := &peerSession{nodeID: peerID, sess: sess, conn: conn, isParent: peerIsParent, created: time.Now()}
	if peerIsParent {
		n.mu.Lock()
		old := n.parent
		n.parent = ps
		n.mu.Unlock()
		if old != nil && old != ps {
			old.close()
		}
	} else {
		n.mu.Lock()
		old := n.children[peerID]
		n.children[peerID] = ps
		n.mu.Unlock()
		if old != nil && old != ps {
			old.close()
		}
	}
	defer func() {
		n.mu.Lock()
		if peerIsParent {
			if n.parent == ps {
				n.parent = nil
			}
		} else if n.children[peerID] == ps {
			delete(n.children, peerID)
		}
		n.mu.Unlock()
		ps.close()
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

func (n *Node) rejectStream(stream *yamux.Stream) {
	defer stream.Close()
	_ = stream.SetWriteDeadline(time.Now().Add(n.openTimeout()))
	_ = writeFrame(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: ErrCodeDenied,
		Message: "data streams may only be opened from parent to child"})
}

func (n *Node) matchChild(target string) *peerSession {
	n.mu.Lock()
	defer n.mu.Unlock()
	var best *peerSession
	for id, ps := range n.children {
		if ps.sess.IsClosed() {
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

// ---- 数据流处理 ----

func (n *Node) handleStream(stream *yamux.Stream, fromPeer string) {
	defer stream.Close()
	n.streamsTotal.Add(1)
	active := n.activeStreams.Add(1)
	defer n.activeStreams.Add(-1)

	_ = stream.SetReadDeadline(time.Now().Add(n.openTimeout()))
	var req OpenRequest
	if err := readFrame(stream, &req); err != nil {
		return
	}
	if active > n.maxStreams() {
		_ = writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: ErrCodeBusy,
			Message: "relay stream limit reached"})
		return
	}
	if req.V != ProtocolVersion {
		_ = writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: ErrCodeBadRequest,
			Message: fmt.Sprintf("unsupported version %d", req.V)})
		return
	}
	if req.Deadline > 0 && time.Now().UnixMilli() > req.Deadline {
		_ = writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: ErrCodeDeadline,
			Message: "request deadline exceeded"})
		return
	}
	if req.Hops <= 0 {
		_ = writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: ErrCodeLoop,
			Message: "hop limit exceeded"})
		return
	}
	if strings.TrimSpace(req.Target) == "" || strings.TrimSpace(req.Service) == "" {
		_ = writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: ErrCodeBadRequest,
			Message: "target and service are required"})
		return
	}

	if req.Target == n.cfg.NodeID {
		_ = stream.SetReadDeadline(time.Time{})
		n.handleLocal(stream, req)
		return
	}
	child := n.matchChild(req.Target)
	if child == nil {
		_ = writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: ErrCodeNoRoute,
			Message: fmt.Sprintf("no route to %s", req.Target)})
		return
	}
	n.forwardStream(stream, child, req)
}

func (n *Node) forwardStream(stream *yamux.Stream, child *peerSession, req OpenRequest) {
	childStream, err := openStreamTimeout(child.sess, n.openTimeout())
	if err != nil {
		_ = writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: ErrCodeUnreachable,
			Message: "next hop tunnel closed"})
		return
	}
	defer childStream.Close()
	_ = childStream.SetDeadline(time.Now().Add(n.openTimeout()))
	req.Hops--
	if err := writeFrame(childStream, req); err != nil {
		_ = writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: ErrCodeUnreachable,
			Message: "write next hop failed"})
		return
	}
	var resp OpenResponse
	if err := readFrame(childStream, &resp); err != nil {
		_ = writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: ErrCodeUnreachable,
			Message: "next hop did not respond"})
		return
	}
	_ = childStream.SetDeadline(time.Time{})
	if !resp.OK {
		_ = writeResponse(stream, resp)
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	_ = writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: true})
	pipe(stream, childStream)
}

func (n *Node) handleLocal(stream *yamux.Stream, req OpenRequest) {
	expose, ok := n.findExpose(req.Service)
	if !ok {
		_ = writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: ErrCodeDenied,
			Message: fmt.Sprintf("service %q is not exposed on %s", req.Service, n.cfg.NodeID)})
		return
	}
	if !allowOrigin(expose.AllowFrom, req.Origin) {
		_ = writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: ErrCodeDenied,
			Message: fmt.Sprintf("origin %q is not allowed to reach service %q", req.Origin, req.Service)})
		return
	}
	d := net.Dialer{Timeout: n.openTimeout(), KeepAlive: keepAliveInterval}
	conn, err := d.DialContext(n.ctx, "tcp", expose.Addr)
	if err != nil {
		_ = writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: false, Error: ErrCodeUnreachable,
			Message: fmt.Sprintf("dial local service %s failed: %v", expose.Addr, err)})
		return
	}
	defer conn.Close()
	if err := writeResponse(stream, OpenResponse{V: ProtocolVersion, OK: true}); err != nil {
		return
	}
	pipe(stream, conn)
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

// Dial 通过中继网络向 target 节点的 service 建立一条字节流连接。
// 返回的 net.Conn 关闭即结束会话；失败返回 *RelayError（CodeOf 取错误码）。
func (n *Node) Dial(ctx context.Context, target, service string) (net.Conn, error) {
	if n.closed.Load() {
		return nil, &RelayError{Code: ErrCodeUnreachable, Message: "relay node is closed"}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	target = strings.TrimSpace(target)
	service = strings.TrimSpace(service)
	if target == "" || service == "" {
		return nil, &RelayError{Code: ErrCodeBadRequest, Message: "target and service are required"}
	}
	if target == n.cfg.NodeID {
		return n.dialLocal(ctx, service)
	}
	child := n.matchChild(target)
	if child == nil {
		return nil, &RelayError{Code: ErrCodeNoRoute, Message: fmt.Sprintf("no route to %s", target)}
	}
	openTimeout := n.openTimeout()
	stream, err := openStreamTimeout(child.sess, openTimeout)
	if err != nil {
		return nil, &RelayError{Code: ErrCodeUnreachable, Message: "next hop tunnel closed"}
	}
	req := OpenRequest{
		V:       ProtocolVersion,
		Target:  target,
		Service: service,
		TraceID: newTraceID(),
		Origin:  n.cfg.NodeID,
		Hops:    n.hopLimit(),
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
		return nil, &RelayError{Code: ErrCodeUnreachable, Message: fmt.Sprintf("write open request: %v", err)}
	}
	var resp OpenResponse
	if err := readFrame(stream, &resp); err != nil {
		close(stopCancel)
		_ = stream.Close()
		if ctx.Err() != nil {
			return nil, &RelayError{Code: ErrCodeDeadline, Message: ctx.Err().Error()}
		}
		return nil, &RelayError{Code: ErrCodeUnreachable, Message: fmt.Sprintf("open response: %v", err)}
	}
	close(stopCancel)
	_ = stream.SetDeadline(time.Time{})
	if !resp.OK {
		_ = stream.Close()
		code := resp.Error
		if code == "" {
			code = ErrCodeUnreachable
		}
		return nil, &RelayError{Code: code, Message: resp.Message}
	}
	return stream, nil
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
	targetConn, err := n.Dial(n.ctx, ing.Target, ing.Service)
	if err != nil {
		n.log.Warn("relay ingress dial failed", "target", ing.Target, "service", ing.Service, "err", err)
		return
	}
	defer targetConn.Close()
	pipe(conn, targetConn)
}

// ---- 工具 ----

func writeResponse(w io.Writer, resp OpenResponse) error {
	deadline := time.Now().Add(5 * time.Second)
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
func pipe(a, b io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		closeWrite(a)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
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

// Stats 返回节点运行态快照。
func (n *Node) Stats() Stats {
	n.mu.Lock()
	children := len(n.children)
	hasParent := n.parent != nil
	n.mu.Unlock()
	return Stats{
		NodeID:        n.cfg.NodeID,
		Children:      children,
		HasParent:     hasParent,
		ActiveStreams: n.activeStreams.Load(),
		StreamsTotal:  n.streamsTotal.Load(),
		DialFailures:  n.dialFailures.Load(),
		Reconnects:    n.reconnects.Load(),
	}
}

// ErrDisabled 是 relay.enabled=false 时构造节点的错误哨兵。
var ErrDisabled = errors.New("relay is disabled")

// IsRelayError 报告 err 是否为带错误码的中继错误。
func IsRelayError(err error) bool {
	var re *RelayError
	return errors.As(err, &re)
}
