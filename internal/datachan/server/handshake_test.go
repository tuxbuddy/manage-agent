package server

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/plugins/sdk"
)

// captureReporter 记录 Report 收到的载荷，供握手矩阵测试断言。
type captureReporter struct {
	mu    sync.Mutex
	items [][]byte
}

func (r *captureReporter) Report(data []byte, _ uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items = append(r.items, append([]byte(nil), data...))
	return nil
}

func (r *captureReporter) snapshot() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]byte(nil), r.items...)
}

// hsWriteFrame 以协议帧格式写一帧（名字 + 大端长度 + 数据）。
func hsWriteFrame(t *testing.T, conn net.Conn, name string, body []byte) {
	t.Helper()
	buf := make([]byte, PluginNameLen+DataLenSize+len(body))
	copy(buf[:PluginNameLen], name)
	binary.BigEndian.PutUint32(buf[PluginNameLen:PluginNameLen+DataLenSize], uint32(len(body)))
	copy(buf[PluginNameLen+DataLenSize:], body)
	if _, err := conn.Write(buf); err != nil {
		t.Fatalf("write frame: %v", err)
	}
}

// hsReadFrame 读一帧；返回名字与载荷。
func hsReadFrame(t *testing.T, conn net.Conn) (string, []byte) {
	t.Helper()
	nameBuf := make([]byte, PluginNameLen)
	if _, err := io.ReadFull(conn, nameBuf); err != nil {
		t.Fatalf("read frame name: %v", err)
	}
	lenBuf := make([]byte, DataLenSize)
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		t.Fatalf("read frame length: %v", err)
	}
	body := make([]byte, binary.BigEndian.Uint32(lenBuf))
	if _, err := io.ReadFull(conn, body); err != nil {
		t.Fatalf("read frame body: %v", err)
	}
	return strings.TrimRight(string(nameBuf), "\x00"), body
}

// hsStartServer 启动一个带 captureReporter 的 Server，返回 server、socket 路径
// 与 reporter。
func hsStartServer(t *testing.T) (*Server, string, *captureReporter) {
	t.Helper()
	// 用尽量短的临时目录，避免 macOS sun_path 限制。
	dir, err := os.MkdirTemp("", "hssrv")
	if err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")
	rep := &captureReporter{}
	s := NewServer(sock, logx.Nop(), rep)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(s.Stop)
	return s, sock, rep
}

// hsDial 带重试地连接 socket。
func hsDial(t *testing.T, sock string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, err := net.Dial("unix", sock)
		if err == nil {
			return conn
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial %s: %v", sock, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestServer_HandshakeAccepted 覆盖矩阵格「新 SDK + 新 agent」：握手被接受、
// ack 内容正确、协商版本登记、握手帧不进入数据上报链路。
func TestServer_HandshakeAccepted(t *testing.T) {
	s, sock, rep := hsStartServer(t)

	conn := hsDial(t, sock)
	defer conn.Close()

	req := sdk.HandshakeRequest{
		SDKVersion:    sdk.SDKVersion,
		Plugin:        "sample",
		PluginVersion: "1.2.0",
		Capabilities: &sdk.Capabilities{
			Name: "linux.process.signal", RiskLevel: sdk.RiskLevelHigh, ApprovalRequired: true,
		},
	}
	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	hsWriteFrame(t, conn, sdk.HandshakeMarker, payload)

	name, body := hsReadFrame(t, conn)
	if name != sdk.HandshakeMarker {
		t.Fatalf("ack frame name = %q, want %q", name, sdk.HandshakeMarker)
	}
	var resp sdk.HandshakeResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("ack not json: %v", err)
	}
	if !resp.OK {
		t.Fatalf("handshake rejected: %+v", resp)
	}
	if resp.NegotiatedVersion != sdk.SDKVersion {
		t.Errorf("negotiated = %d, want %d", resp.NegotiatedVersion, sdk.SDKVersion)
	}
	if resp.MinSupported != sdk.MinSupportedSDKVersion || resp.MaxSupported != sdk.MaxSupportedSDKVersion {
		t.Errorf("supported range = [%d,%d], want [%d,%d]",
			resp.MinSupported, resp.MaxSupported, sdk.MinSupportedSDKVersion, sdk.MaxSupportedSDKVersion)
	}

	// 握手后推一条数据：只有数据帧进入 Reporter。
	hsWriteFrame(t, conn, "sample", []byte("hello"))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if items := rep.snapshot(); len(items) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	items := rep.snapshot()
	if len(items) != 1 {
		t.Fatalf("reporter received %d frames, want 1 (handshake must not be forwarded)", len(items))
	}
	if string(items[0]) != "hello" {
		t.Errorf("reported payload = %q, want hello", items[0])
	}

	// 实连登记：协商版本与能力声明落库。
	regs := s.SDKRegistrations()
	if len(regs) != 1 {
		t.Fatalf("registrations = %d, want 1", len(regs))
	}
	reg := regs[0]
	if reg.Plugin != "sample" || reg.SDKVersion != sdk.SDKVersion || reg.NegotiatedVersion != sdk.SDKVersion {
		t.Errorf("registration = %+v", reg)
	}
	if reg.Capabilities == nil || reg.Capabilities.RiskLevel != sdk.RiskLevelHigh || !reg.Capabilities.ApprovalRequired {
		t.Errorf("registration capabilities = %+v", reg.Capabilities)
	}
	if reg.PluginVersion != "1.2.0" {
		t.Errorf("registration plugin_version = %q, want 1.2.0", reg.PluginVersion)
	}
	if reg.At.IsZero() {
		t.Error("registration timestamp missing")
	}
}

// TestServer_HandshakeRejected 覆盖矩阵格「版本不兼容」：结构化拒绝（带
// 支持范围与原因）后连接被关闭，数据不被转发，也没有登记。
func TestServer_HandshakeRejected(t *testing.T) {
	s, sock, rep := hsStartServer(t)

	conn := hsDial(t, sock)
	defer conn.Close()

	payload, _ := json.Marshal(sdk.HandshakeRequest{SDKVersion: sdk.MaxSupportedSDKVersion + 1, Plugin: "future"})
	hsWriteFrame(t, conn, sdk.HandshakeMarker, payload)

	name, body := hsReadFrame(t, conn)
	if name != sdk.HandshakeMarker {
		t.Fatalf("ack frame name = %q", name)
	}
	var resp sdk.HandshakeResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("ack not json: %v", err)
	}
	if resp.OK {
		t.Fatal("handshake should be rejected")
	}
	if resp.Reason == "" {
		t.Error("rejection must carry a reason")
	}
	if resp.MinSupported != sdk.MinSupportedSDKVersion || resp.MaxSupported != sdk.MaxSupportedSDKVersion {
		t.Errorf("supported range missing: %+v", resp)
	}

	// 连接应被服务端关闭：下一次读得到 EOF。
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("connection should be closed after structured rejection")
	}

	if items := rep.snapshot(); len(items) != 0 {
		t.Errorf("rejected connection must not report data, got %v", items)
	}
	if regs := s.SDKRegistrations(); len(regs) != 0 {
		t.Errorf("rejected connection must not register, got %+v", regs)
	}
}

// TestServer_HandshakeMalformedPayload 非法握手载荷同样结构化拒绝。
func TestServer_HandshakeMalformedPayload(t *testing.T) {
	s, sock, _ := hsStartServer(t)

	conn := hsDial(t, sock)
	defer conn.Close()

	hsWriteFrame(t, conn, sdk.HandshakeMarker, []byte("{not-json"))

	name, body := hsReadFrame(t, conn)
	if name != sdk.HandshakeMarker {
		t.Fatalf("ack frame name = %q", name)
	}
	var resp sdk.HandshakeResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("ack not json: %v", err)
	}
	if resp.OK || resp.Reason == "" {
		t.Errorf("malformed payload must be rejected with reason, got %+v", resp)
	}
	if regs := s.SDKRegistrations(); len(regs) != 0 {
		t.Errorf("rejected handshake must not register, got %+v", regs)
	}
}

// TestServer_LegacyClientWithoutHandshake 覆盖矩阵格「旧 SDK + 新 agent」：
// 无握手帧的旧 SDK 连接保持兼容（数据照常上报），并按缺省 legacy（版本 0）
// 登记——absent-field default。
func TestServer_LegacyClientWithoutHandshake(t *testing.T) {
	s, sock, rep := hsStartServer(t)

	conn := hsDial(t, sock)
	defer conn.Close()

	hsWriteFrame(t, conn, "legacy-plugin", []byte("legacy-data"))

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if items := rep.snapshot(); len(items) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	items := rep.snapshot()
	if len(items) != 1 || string(items[0]) != "legacy-data" {
		t.Fatalf("reporter = %v, want [legacy-data]", items)
	}

	regs := s.SDKRegistrations()
	if len(regs) != 1 {
		t.Fatalf("registrations = %d, want 1", len(regs))
	}
	reg := regs[0]
	if reg.Plugin != "legacy-plugin" {
		t.Errorf("registration plugin = %q", reg.Plugin)
	}
	if reg.SDKVersion != 0 || reg.NegotiatedVersion != 0 {
		t.Errorf("legacy registration versions = %+v, want zeros", reg)
	}
}

// TestServer_SDKRegistrationsSorted 两台插件（两条连接各握手一次）登记按
// 插件名排序返回。
func TestServer_SDKRegistrationsSorted(t *testing.T) {
	s, sock, _ := hsStartServer(t)

	handshake := func(plugin string) {
		conn := hsDial(t, sock)
		defer conn.Close()
		payload, _ := json.Marshal(sdk.HandshakeRequest{SDKVersion: sdk.SDKVersion, Plugin: plugin})
		hsWriteFrame(t, conn, sdk.HandshakeMarker, payload)
		hsReadFrame(t, conn) // 读走 ack，让服务端完成登记
	}
	handshake("zz-plugin")
	handshake("aa-plugin")

	regs := s.SDKRegistrations()
	if len(regs) != 2 {
		t.Fatalf("registrations = %d, want 2", len(regs))
	}
	if regs[0].Plugin != "aa-plugin" || regs[1].Plugin != "zz-plugin" {
		t.Errorf("registrations not sorted by plugin: %q, %q", regs[0].Plugin, regs[1].Plugin)
	}
}
