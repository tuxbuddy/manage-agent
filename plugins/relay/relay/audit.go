package relay

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// OpenAuditEvent 是一条 OPEN 审计事件（由入口节点在 Dial 结果确定/成功流关闭时产生）。
type OpenAuditEvent struct {
	TraceID    string `json:"trace_id"`
	NodeID     string `json:"node_id"`
	Origin     string `json:"origin"`
	Target     string `json:"target"`
	Service    string `json:"service"`
	Result     string `json:"result"`
	DurationMs int64  `json:"duration_ms"`
	Bytes      int64  `json:"bytes"`
	ObservedAt string `json:"observed_at"`
}

// Options 是 Node 的可选依赖（测试或插件入口注入）。
type Options struct {
	// AuditSink 非空时每次 OPEN 结果都会回调一条审计事件（按结果/流关闭触发）。
	AuditSink func(OpenAuditEvent)
}

func (n *Node) emitOpenAudit(ev OpenAuditEvent) {
	if n.auditSink == nil {
		return
	}
	if ev.NodeID == "" {
		ev.NodeID = n.cfg.NodeID
	}
	if ev.ObservedAt == "" {
		ev.ObservedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	n.auditSink(ev)
}

// auditConn 包裹成功 OPEN 的返回连接：统计本流字节数并在 Close 时上报
// result=ok 的审计事件（同时保留内层 countingConn 的节点全局字节统计）。
type auditConn struct {
	net.Conn
	node   *Node
	event  OpenAuditEvent
	start  time.Time
	total  atomic.Int64
	closed sync.Once
}

func (n *Node) wrapAuditConn(conn net.Conn, ev OpenAuditEvent, start time.Time) net.Conn {
	if n.auditSink == nil {
		return conn
	}
	return &auditConn{Conn: conn, node: n, event: ev, start: start}
}

func (c *auditConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.total.Add(int64(n))
	}
	return n, err
}

func (c *auditConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.total.Add(int64(n))
	}
	return n, err
}

func (c *auditConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func (c *auditConn) Close() error {
	err := c.Conn.Close()
	c.closed.Do(func() {
		ev := c.event
		ev.Result = OpenResultOK
		ev.DurationMs = time.Since(c.start).Milliseconds()
		ev.Bytes = c.total.Load()
		c.node.emitOpenAudit(ev)
	})
	return err
}
