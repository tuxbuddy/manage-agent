// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package connector

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"go.uber.org/zap"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
)

// Connector 管理到 Gateway 的 TCP+mTLS 连接。
type Connector struct {
	addrs     []string
	dataDir   string
	conn      net.Conn
	mu        sync.Mutex
	connected bool
	log       *zap.Logger

	// writeMu 串行化并发 SendFrame 的写帧操作，避免多 goroutine
	// 向同一连接交错写入字节流导致协议帧损坏。与 mu 解耦，避免写
	// 操作（含 10s 写超时）阻塞 ReadFrame 取连接引用。
	writeMu sync.Mutex

	// 断连通知机制：任一组件检测到连接异常时调用 TriggerReconnect，
	// supervisor 通过 Notify() 接收信号后启动重连流程。
	notifyCh   chan struct{}
	notifyOnce sync.Once
}

// New 创建一个新的 Connector。
func New(addrs []string, dataDir string, log *zap.Logger) *Connector {
	return &Connector{
		addrs:    addrs,
		dataDir:  dataDir,
		log:      log,
		notifyCh: make(chan struct{}),
	}
}

// Connect 建立到 Gateway 的连接。
// 若客户端证书已存在则使用 mTLS；否则使用仅服务端 TLS 进行注册。
func (c *Connector) Connect() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	tlsCfg, err := c.buildTLSConfig()
	if err != nil {
		return fmt.Errorf("build TLS config: %w", err)
	}

	// 按轮转方式依次尝试每个地址。
	for _, addr := range c.addrs {
		conn, err := tls.DialWithDialer(
			&net.Dialer{Timeout: 10 * time.Second},
			"tcp", addr, tlsCfg,
		)
		if err != nil {
			c.log.Warn("connect failed", zap.String("addr", addr), zap.Error(err))
			continue
		}
		c.conn = conn
		c.connected = true
		c.log.Info("connected to gateway", zap.String("addr", addr))
		return nil
	}
	return fmt.Errorf("failed to connect to any gateway")
}

// Close 关闭连接。
func (c *Connector) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
		c.connected = false
	}
}

// IsConnected 返回连接器当前是否已连接。
func (c *Connector) IsConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connected
}

// LocalIP 返回已建立连接的本机 IP（不含端口）。
// 未连接时返回空字符串。
func (c *Connector) LocalIP() string {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return ""
	}
	if addr, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		return addr.IP.String()
	}
	return ""
}

// SendFrame 向 Gateway 发送一个帧。写超时 10s 防止 TCP 半开假成功。
// 并发调用时通过 writeMu 串行化整个写帧操作，确保单帧字节流完整写入，
// 避免多 goroutine 交错写入导致接收端协议帧解析失败。
func (c *Connector) SendFrame(frame *protocol.Frame) error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()

	if conn == nil {
		return fmt.Errorf("not connected")
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if err := conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return fmt.Errorf("set write deadline: %w", err)
	}
	err := protocol.Encode(conn, frame)
	// 清除 deadline，避免影响后续读操作。
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

// ReadFrame 从 Gateway 读取一个帧。
func (c *Connector) ReadFrame() (*protocol.Frame, error) {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()

	if conn == nil {
		return nil, fmt.Errorf("not connected")
	}
	return protocol.Decode(conn)
}

// HasClientCert 在客户端证书文件存在时返回 true。
func (c *Connector) HasClientCert() bool {
	certPath := c.dataDir + "/client.crt"
	keyPath := c.dataDir + "/client.key"
	_, err1 := os.Stat(certPath)
	_, err2 := os.Stat(keyPath)
	return err1 == nil && err2 == nil
}

func (c *Connector) buildTLSConfig() (*tls.Config, error) {
	caPath := c.dataDir + "/ca.crt"
	caCert, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("parse CA cert failed")
	}

	tlsCfg := &tls.Config{
		RootCAs:    caPool,
		MinVersion: tls.VersionTLS13,
	}

	// 客户端证书可用时加载（mTLS）。
	certPath := c.dataDir + "/client.crt"
	keyPath := c.dataDir + "/client.key"
	if _, err := os.Stat(certPath); err == nil {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			c.log.Warn("failed to load client cert, falling back to server-only TLS", zap.Error(err))
		} else {
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
	}

	return tlsCfg, nil
}

// Notify 返回一个 channel，当连接需要重建时会被关闭一次。
// supervisor 应在此 channel 上阻塞，收到信号后启动重连流程。
func (c *Connector) Notify() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.notifyCh
}

// TriggerReconnect 通知 supervisor 当前连接已不可用。
// 内部使用 sync.Once 确保同一 epoch 内多组件并发触发时只关闭一次 channel。
func (c *Connector) TriggerReconnect(reason string) {
	c.notifyOnce.Do(func() {
		c.log.Warn("connection lost, triggering reconnect", zap.String("reason", reason))
		close(c.notifyCh)
	})
}

// ResetForNewEpoch 在 ReconnectLoop 成功后由 supervisor 调用，
// 重建 notify channel 和 Once，为下一个连接代际做准备。
func (c *Connector) ResetForNewEpoch() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.notifyCh = make(chan struct{})
	c.notifyOnce = sync.Once{}
}
