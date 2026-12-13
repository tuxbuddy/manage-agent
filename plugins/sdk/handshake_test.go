package sdk

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeAgent 是握手矩阵测试用的假 agent：按用例需要应答握手帧、消费数据帧。
type fakeAgent struct {
	listener net.Listener

	mu      sync.Mutex
	gotReq  HandshakeRequest // 收到的握手声明（ack-ok / reject 用例断言用）
	hadReq  bool
	dataAll []string // 收到的数据帧（name 列表）
}

// startFakeAgent 起一个 unix socket 假 agent，返回 socket 路径。
// behavior 在读完第一帧（应为握手帧）后被调用；返回 true 表示继续按
// 数据帧消费后续帧，false 表示直接关闭连接。
func startFakeAgent(t *testing.T, behavior func(t *testing.T, a *fakeAgent, conn net.Conn, name string, body []byte) bool) (*fakeAgent, string) {
	t.Helper()
	// 用尽量短的临时目录：macOS unix socket 受 sun_path（104 字节）限制，
	// t.TempDir() 的长路径会 bind 失败。
	dir, err := os.MkdirTemp("", "sdk")
	if err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := dir + "/s.sock"
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	a := &fakeAgent{listener: listener}
	go func() {
		// 循环 Accept：被拒绝的客户端重连时会再次走完整握手。
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			a.serve(t, conn, behavior)
		}
	}()
	return a, sock
}

// serve 处理一条连接：首帧按握手语义分发，随后按数据帧消费。
func (a *fakeAgent) serve(t *testing.T, conn net.Conn, behavior func(t *testing.T, a *fakeAgent, conn net.Conn, name string, body []byte) bool) {
	defer conn.Close()
	name, body, err := readFrame(conn)
	if err != nil {
		return
	}
	if name == HandshakeMarker {
		a.mu.Lock()
		a.hadReq = true
		_ = json.Unmarshal(body, &a.gotReq)
		a.mu.Unlock()
		if !behavior(t, a, conn, name, body) {
			return
		}
		a.consumeData(conn)
		return
	}
	// 旧 agent 视角：第一帧就是数据帧。
	a.mu.Lock()
	a.dataAll = append(a.dataAll, name)
	a.mu.Unlock()
	a.consumeData(conn)
}

// consumeData 持续读数据帧直到连接关闭或出错（仅记录帧名）。
func (a *fakeAgent) consumeData(conn net.Conn) {
	for {
		name, _, err := readFrame(conn)
		if err != nil {
			return
		}
		a.mu.Lock()
		a.dataAll = append(a.dataAll, name)
		a.mu.Unlock()
	}
}

func (a *fakeAgent) snapshot() (HandshakeRequest, bool, []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.gotReq, a.hadReq, append([]string(nil), a.dataAll...)
}

// waitFrames 轮询等待 fake agent 记录到 n 条数据帧（推送成功返回与后台
// goroutine 记录之间存在竞态）。
func waitFrames(t *testing.T, a *fakeAgent, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, _, data := a.snapshot()
		if len(data) >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent recorded %d data frames, want %d", len(data), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// readFrame 读取一帧（64 字节名字 + 4 字节大端长度 + 数据）。
func readFrame(conn net.Conn) (string, []byte, error) {
	nameBuf := make([]byte, PluginNameLen)
	if _, err := io.ReadFull(conn, nameBuf); err != nil {
		return "", nil, err
	}
	lenBuf := make([]byte, dataLenSize)
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		return "", nil, err
	}
	msgLen := binary.BigEndian.Uint32(lenBuf)
	body := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		return "", nil, err
	}
	return strings.TrimRight(string(nameBuf), "\x00"), body, nil
}

// writeAckFrame 以帧格式写一条握手应答。
func writeAckFrame(t *testing.T, conn net.Conn, resp HandshakeResponse) {
	t.Helper()
	payload, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal ack: %v", err)
	}
	buf := make([]byte, PluginNameLen+dataLenSize+len(payload))
	copy(buf[:PluginNameLen], HandshakeMarker)
	binary.BigEndian.PutUint32(buf[PluginNameLen:PluginNameLen+dataLenSize], uint32(len(payload)))
	copy(buf[PluginNameLen+dataLenSize:], payload)
	if _, err := conn.Write(buf); err != nil {
		t.Fatalf("write ack: %v", err)
	}
}

// newClientOn 为隔离用例构造独立客户端并指向 sock。
func newClientOn(t *testing.T, sock string) (*Client, func()) {
	t.Helper()
	orig := SocketPath
	SocketPath = sock
	c := NewClient()
	return c, func() {
		_ = c.Close()
		SocketPath = orig
	}
}

// handleFirstFrame 读取连接上的第一帧：握手帧 → 应答 ok ack（新 agent 行为，
// 供既有推链路测试的假 agent 复用）；数据帧 → 经 onFrame 交还调用方。
func handleFirstFrame(t *testing.T, conn net.Conn, onFrame func(name string, data []byte)) {
	t.Helper()
	name, data, err := readFrame(conn)
	if err != nil {
		return
	}
	if name == HandshakeMarker {
		writeAckFrame(t, conn, HandshakeResponse{OK: true, NegotiatedVersion: SDKVersion})
		return
	}
	if onFrame != nil {
		onFrame(name, data)
	}
}

// ackHandshakeThen 一次性服务「握手 + 一条数据帧」：应答握手 ack 后读下
// 一帧交给 onFrame（供只 Accept 一条连接的旧测试复用）。
func ackHandshakeThen(t *testing.T, conn net.Conn, onFrame func(name string, data []byte)) {
	t.Helper()
	handleFirstFrame(t, conn, nil)
	name, data, err := readFrame(conn)
	if err != nil {
		return
	}
	onFrame(name, data)
}

// TestHandshakeMatrix 覆盖 issue #6 的握手矩阵：
// 新客户端 × 新 agent（ok / 拒绝 / 未来版本）× 旧 agent（不应答 / 应答不合法）。
func TestHandshakeMatrix(t *testing.T) {
	origAckTimeout := handshakeAckTimeout
	handshakeAckTimeout = 150 * time.Millisecond
	defer func() { handshakeAckTimeout = origAckTimeout }()

	t.Run("new agent ack ok", func(t *testing.T) {
		a, sock := startFakeAgent(t, func(t *testing.T, a *fakeAgent, conn net.Conn, _ string, _ []byte) bool {
			writeAckFrame(t, conn, HandshakeResponse{OK: true, NegotiatedVersion: SDKVersion,
				MinSupported: MinSupportedSDKVersion, MaxSupported: MaxSupportedSDKVersion})
			return true
		})
		c, cleanup := newClientOn(t, sock)
		defer cleanup()

		if err := c.PushBatch("sample", [][]byte{[]byte("hello")}); err != nil {
			t.Fatalf("push: %v", err)
		}
		if got := c.NegotiatedVersion(); got != SDKVersion {
			t.Errorf("negotiated = %d, want %d", got, SDKVersion)
		}
		waitFrames(t, a, 1)
		req, hadReq, data := a.snapshot()
		if !hadReq {
			t.Fatal("agent did not receive handshake")
		}
		if req.SDKVersion != SDKVersion {
			t.Errorf("handshake sdk_version = %d, want %d", req.SDKVersion, SDKVersion)
		}
		if len(data) != 1 || data[0] != "sample" {
			t.Errorf("data frames = %v, want [sample]", data)
		}
	})

	t.Run("new agent rejects out of range with structured error", func(t *testing.T) {
		a, sock := startFakeAgent(t, func(t *testing.T, a *fakeAgent, conn net.Conn, _ string, _ []byte) bool {
			writeAckFrame(t, conn, HandshakeResponse{OK: false,
				MinSupported: MinSupportedSDKVersion, MaxSupported: MaxSupportedSDKVersion,
				Reason: "version too new"})
			return false
		})
		c, cleanup := newClientOn(t, sock)
		defer cleanup()

		err := c.PushBatch("sample", [][]byte{[]byte("hello")})
		var inc *IncompatibleSDKError
		if !errors.As(err, &inc) {
			t.Fatalf("want *IncompatibleSDKError, got %v", err)
		}
		if inc.SDKVersion != SDKVersion || inc.ServerMin != MinSupportedSDKVersion || inc.ServerMax != MaxSupportedSDKVersion {
			t.Errorf("error fields = %+v", inc)
		}
		if !strings.Contains(err.Error(), "supported range") || !strings.Contains(err.Error(), "version too new") {
			t.Errorf("error text lacks diagnostics: %v", err)
		}
		if got := c.NegotiatedVersion(); got != 0 {
			t.Errorf("negotiated should stay 0 after rejection, got %d", got)
		}
		if _, hadReq, _ := a.snapshot(); !hadReq {
			t.Error("agent did not receive handshake")
		}
		// 被拒后继续推送仍然失败（每次重连都重新握手），错误类型保持结构化。
		err2 := c.PushBatch("sample", [][]byte{[]byte("again")})
		var inc2 *IncompatibleSDKError
		if !errors.As(err2, &inc2) {
			t.Fatalf("second push after rejection: want *IncompatibleSDKError, got %v", err2)
		}
	})

	t.Run("old agent no reply falls back to legacy", func(t *testing.T) {
		// 旧 agent：不应答握手帧，把后续帧当普通数据消费。
		a, sock := startFakeAgent(t, func(t *testing.T, a *fakeAgent, conn net.Conn, _ string, _ []byte) bool {
			return true
		})
		c, cleanup := newClientOn(t, sock)
		defer cleanup()

		if err := c.PushBatch("sample", [][]byte{[]byte("hello")}); err != nil {
			t.Fatalf("push should fall back to legacy on old agent: %v", err)
		}
		if got := c.NegotiatedVersion(); got != 0 {
			t.Errorf("negotiated = %d, want 0 (legacy)", got)
		}
		waitFrames(t, a, 1)
		if _, _, data := a.snapshot(); len(data) != 1 || data[0] != "sample" {
			t.Errorf("data frames = %v, want [sample]", data)
		}
	})

	t.Run("malformed ack falls back to legacy", func(t *testing.T) {
		_, sock := startFakeAgent(t, func(t *testing.T, _ *fakeAgent, conn net.Conn, _ string, _ []byte) bool {
			// 应答不是合法 JSON（例如未来版本引入了未知编码）：按 legacy 放行。
			payload := []byte("not-json")
			buf := make([]byte, PluginNameLen+dataLenSize+len(payload))
			copy(buf[:PluginNameLen], HandshakeMarker)
			binary.BigEndian.PutUint32(buf[PluginNameLen:PluginNameLen+dataLenSize], uint32(len(payload)))
			copy(buf[PluginNameLen+dataLenSize:], payload)
			if _, err := conn.Write(buf); err != nil {
				t.Fatalf("write: %v", err)
			}
			return true
		})
		c, cleanup := newClientOn(t, sock)
		defer cleanup()

		if err := c.PushBatch("sample", [][]byte{[]byte("hello")}); err != nil {
			t.Fatalf("push should fall back to legacy on malformed ack: %v", err)
		}
		if got := c.NegotiatedVersion(); got != 0 {
			t.Errorf("negotiated = %d, want 0 (legacy)", got)
		}
	})

	t.Run("future agent negotiated version recorded", func(t *testing.T) {
		_, sock := startFakeAgent(t, func(t *testing.T, _ *fakeAgent, conn net.Conn, _ string, _ []byte) bool {
			// agent 是协议权威：应答 OK + 自己的协商版本，客户端如实记录。
			writeAckFrame(t, conn, HandshakeResponse{OK: true, NegotiatedVersion: 2,
				MinSupported: 1, MaxSupported: 2})
			return true
		})
		c, cleanup := newClientOn(t, sock)
		defer cleanup()

		if err := c.PushBatch("sample", [][]byte{[]byte("hello")}); err != nil {
			t.Fatalf("push: %v", err)
		}
		if got := c.NegotiatedVersion(); got != 2 {
			t.Errorf("negotiated = %d, want 2", got)
		}
	})

	t.Run("declared capabilities reach agent", func(t *testing.T) {
		a, sock := startFakeAgent(t, func(t *testing.T, a *fakeAgent, conn net.Conn, _ string, _ []byte) bool {
			writeAckFrame(t, conn, HandshakeResponse{OK: true, NegotiatedVersion: SDKVersion})
			return true
		})
		c, cleanup := newClientOn(t, sock)
		defer cleanup()
		c.DeclareCapabilities(&Capabilities{
			Name: "linux.process.signal", Version: "v1", Provider: "system-monitor",
			RiskLevel: RiskLevelHigh, ApprovalRequired: true,
			Requirements: Requirements{OS: "linux", Privileges: []string{"CAP_KILL"}},
			Supports:     Supports{Verification: true},
		})

		if err := c.PushBatch("sample", [][]byte{[]byte("hello")}); err != nil {
			t.Fatalf("push: %v", err)
		}
		req, hadReq, _ := a.snapshot()
		if !hadReq {
			t.Fatal("agent did not receive handshake")
		}
		if req.Capabilities == nil {
			t.Fatal("capabilities missing from handshake payload")
		}
		if req.Capabilities.RiskLevel != RiskLevelHigh || !req.Capabilities.ApprovalRequired {
			t.Errorf("capabilities = %+v", req.Capabilities)
		}
		if len(req.Capabilities.Requirements.Privileges) != 1 || req.Capabilities.Requirements.Privileges[0] != "CAP_KILL" {
			t.Errorf("requirements.privileges = %v, want [CAP_KILL]", req.Capabilities.Requirements.Privileges)
		}
	})
}

// TestHandshakeRequest_DecodeOldFieldsMissing 旧 SDK 的握手载荷缺字段时
// JSON 解码保持缺省值（absent-field default 的前提）。
func TestHandshakeRequest_DecodeOldFieldsMissing(t *testing.T) {
	var req HandshakeRequest
	if err := json.Unmarshal([]byte(`{"sdk_version":1}`), &req); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if req.SDKVersion != 1 || req.Plugin != "" || req.Capabilities != nil {
		t.Errorf("req = %+v", req)
	}
}

// TestIsSDKVersionSupported 验收口径：范围内的版本放行，范围外（含 legacy 0）
// 不被当成可协商版本。
func TestIsSDKVersionSupported(t *testing.T) {
	if !IsSDKVersionSupported(SDKVersion) {
		t.Errorf("current SDKVersion must be supported")
	}
	if IsSDKVersionSupported(0) {
		t.Errorf("legacy 0 must not pass as a negotiated version")
	}
	if IsSDKVersionSupported(MinSupportedSDKVersion - 1) || IsSDKVersionSupported(MaxSupportedSDKVersion + 1) {
		t.Errorf("out-of-range versions must not pass")
	}
}

// TestIsValidRiskLevel 风险级别校验。
func TestIsValidRiskLevel(t *testing.T) {
	for _, ok := range []string{"", RiskLevelLow, RiskLevelMedium, RiskLevelHigh} {
		if !IsValidRiskLevel(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"extreme", "HIGH", "critical"} {
		if IsValidRiskLevel(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

// TestIncompatibleSDKError_Error 文本包含双方版本范围与原因（可诊断性）。
func TestIncompatibleSDKError_Error(t *testing.T) {
	err := &IncompatibleSDKError{SDKVersion: 3, ServerMin: 1, ServerMax: 1, Reason: "nope"}
	text := err.Error()
	for _, want := range []string{"3", "[1,1]", "nope"} {
		if !strings.Contains(text, want) {
			t.Errorf("error text %q missing %q", text, want)
		}
	}
}
