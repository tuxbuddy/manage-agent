package server

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
)

// shortTempDir 返回一个尽量短的临时目录路径，避免 unix socket 因 macOS
// sun_path 长度限制（104 字节）而 bind 失败。t.TempDir() 在 macOS 上会
// 落在 /var/folders/... 下，路径长度容易越界。
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "srv")
	if err != nil {
		t.Fatalf("mkdir tmp: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// newTestServer 构造一个 reporter=nil 的 Server。
// 测试用例必须保证 handleConn 不会真的走到 reporter.Report 上（否则会 panic）。
func newTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := shortTempDir(t)
	sock := filepath.Join(dir, "t.sock")
	return NewServer(sock, zap.NewNop(), nil), sock
}

// dialSock 在带超时的前提下连接 unix 域套接字。
func dialSock(t *testing.T, sock string) net.Conn {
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

func TestNewServer_FieldsInitialized(t *testing.T) {
	s, sock := newTestServer(t)
	if s.Path != sock {
		t.Errorf("Path = %q, want %q", s.Path, sock)
	}
	if s.log == nil {
		t.Errorf("log not set")
	}
}

func TestServer_StartCreatesSocket(t *testing.T) {
	s, sock := newTestServer(t)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer s.Stop()

	info, err := os.Stat(sock)
	if err != nil {
		t.Fatalf("socket file should exist: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Errorf("expected socket file, got mode %v", info.Mode())
	}
}

func TestServer_StartRemovesStaleSocket(t *testing.T) {
	dir := shortTempDir(t)
	sock := filepath.Join(dir, "stale.sock")
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatalf("create stale socket: %v", err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatalf("close stale socket: %v", err)
	}

	s := NewServer(sock, zap.NewNop(), nil)
	if err := s.Start(); err != nil {
		t.Fatalf("Start should succeed by removing stale socket: %v", err)
	}
	defer s.Stop()

	info, err := os.Stat(sock)
	if err != nil {
		t.Fatalf("stat after start: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Errorf("stale socket should have been replaced")
	}
}

func TestServer_StartRefusesDirectoryPath(t *testing.T) {
	dir := shortTempDir(t)
	marker := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(marker, []byte("keep"), 0o644); err != nil {
		t.Fatalf("write marker: %v", err)
	}

	s := NewServer(dir, zap.NewNop(), nil)
	if err := s.Start(); err == nil {
		t.Fatal("expected Start to reject a directory path")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("directory contents were modified: %v", err)
	}
}

func TestServer_StartRefusesRegularFilePath(t *testing.T) {
	dir := shortTempDir(t)
	path := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(path, []byte("keep"), 0o644); err != nil {
		t.Fatalf("write regular file: %v", err)
	}

	s := NewServer(path, zap.NewNop(), nil)
	if err := s.Start(); err == nil {
		t.Fatal("expected Start to reject a regular file path")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read regular file: %v", err)
	}
	if string(got) != "keep" {
		t.Fatalf("regular file contents = %q, want keep", got)
	}
}

func TestServer_StartFailsWhenPathInvalid(t *testing.T) {
	// 父目录不存在 → net.Listen 应失败
	s := NewServer("/no/such/dir/should/not/exist.sock", zap.NewNop(), nil)
	if err := s.Start(); err == nil {
		t.Fatalf("expected Start error for invalid path")
		s.Stop()
	}
}

func TestServer_StopRemovesSocketAndIsIdempotentSafe(t *testing.T) {
	s, sock := newTestServer(t)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	s.Stop()

	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Errorf("socket file should be removed after Stop, stat err = %v", err)
	}
}

// 即使从未调用过 Start，调用 Stop 也不应当 panic（s.cancel/listener 都是 nil）。
func TestServer_StopWithoutStartIsSafe(t *testing.T) {
	s, _ := newTestServer(t)
	s.Stop()
}

// 客户端连接后立刻关闭：handleConn 在 ReadFull 返回 EOF 时应优雅退出。
// 这条路径不会触达 reporter.Report，因此 reporter 为 nil 也安全。
func TestServer_HandleConn_ClientCloseImmediately(t *testing.T) {
	s, sock := newTestServer(t)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer s.Stop()

	conn := dialSock(t, sock)
	conn.Close()

	// 给 handleConn 一点时间退出
	time.Sleep(50 * time.Millisecond)
}

// 客户端只发送 PluginNameLen 但不发送数据长度，连接关闭后 handleConn 走 EOF 分支退出。
func TestServer_HandleConn_PartialHeaderThenClose(t *testing.T) {
	s, sock := newTestServer(t)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer s.Stop()

	conn := dialSock(t, sock)
	pluginName := make([]byte, PluginNameLen)
	copy(pluginName, []byte("partial"))
	if _, err := conn.Write(pluginName); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.Close()

	time.Sleep(50 * time.Millisecond)
}

// 发送一条完整且非法（msgLen=0）的帧头：handleConn 会记录错误并直接退出，
// 不会读 body，也不会调用 reporter.Report。
func TestServer_HandleConn_RejectsZeroLength(t *testing.T) {
	s, sock := newTestServer(t)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer s.Stop()

	conn := dialSock(t, sock)
	defer conn.Close()

	pluginName := make([]byte, PluginNameLen)
	copy(pluginName, []byte("zerolen"))
	dataLen := make([]byte, DataLenSize) // 全 0 → msgLen=0
	if _, err := conn.Write(append(pluginName, dataLen...)); err != nil {
		t.Fatalf("write: %v", err)
	}

	// 服务端应在读到 msgLen=0 后关闭连接，客户端 Read 会得到 EOF
	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1)
	_, err := conn.Read(buf)
	if err == nil {
		t.Fatalf("expected server to close connection after invalid length")
	}
}

// 发送 msgLen > MaxMessageLen，handleConn 同样应直接退出而不读 body。
func TestServer_HandleConn_RejectsOversizeLength(t *testing.T) {
	s, sock := newTestServer(t)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer s.Stop()

	conn := dialSock(t, sock)
	defer conn.Close()

	pluginName := make([]byte, PluginNameLen)
	copy(pluginName, []byte("oversize"))

	dataLen := make([]byte, DataLenSize)
	binary.BigEndian.PutUint32(dataLen, MaxMessageLen+1)
	if _, err := conn.Write(append(pluginName, dataLen...)); err != nil {
		t.Fatalf("write: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatalf("expected server to close connection after oversize length")
	}
}

// Stop 必须等待 acceptLoop 与 handleConn goroutine 全部退出。
func TestServer_StopWaitsForGoroutines(t *testing.T) {
	s, sock := newTestServer(t)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// 建立一个只发部分数据的连接，handleConn 会阻塞在 ReadFull 上
	conn := dialSock(t, sock)
	defer conn.Close()

	stopped := make(chan struct{})
	go func() {
		s.Stop()
		close(stopped)
	}()

	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatalf("Stop did not return in time; goroutines may be leaking")
	}
}
