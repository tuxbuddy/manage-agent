// read_deadline_test.go 连接读超时的回归（#122）：连上不发的连接被握手
// 超时关闭、握手后静默的连接被空闲超时关闭——挂住的插件连接不再永久
// 占住 goroutine + fd。
package server

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

// withShortDeadlines 注入短读超时，返回恢复函数（原子量，与在途
// handleConn 的读并发安全）。
func withShortDeadlines(handshake, idle time.Duration) func() {
	old := readDeadlines.Load().(readDeadlineConfig)
	readDeadlines.Store(readDeadlineConfig{handshake: handshake, idle: idle})
	return func() { readDeadlines.Store(old) }
}

// TestConnHandshakeReadTimeout 连接建立后不发任何字节：握手读超时内
// 服务端必须断开（客户端读到 EOF / err），不再永久挂住。
func TestConnHandshakeReadTimeout(t *testing.T) {
	s, sock, _ := hsStartServer(t)
	restore := withShortDeadlines(150*time.Millisecond, time.Minute)
	// 先停服务器（handleConn 退出）再恢复超时变量，避免 -race 竞争。
	t.Cleanup(func() { s.Stop(); restore() })

	conn := dialSock(t, sock)
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	start := time.Now()
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("server should close a silent connection after handshake timeout")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("handshake timeout took %v, want ~150ms", elapsed)
	}
}

// TestConnIdleReadTimeout 握手完成后的静默连接：空闲阈值到期被断开；
// 持续发帧的连接不受影响。
func TestConnIdleReadTimeout(t *testing.T) {
	s, sock, rep := hsStartServer(t)
	restore := withShortDeadlines(time.Minute, 200*time.Millisecond)
	t.Cleanup(func() { s.Stop(); restore() })

	conn := dialSock(t, sock)
	defer conn.Close()

	// 发一帧合法数据（非握手名）：连接进入空闲计时。
	frame := func(name string, payload string) []byte {
		buf := make([]byte, PluginNameLen+DataLenSize+len(payload))
		copy(buf, name)
		binary.BigEndian.PutUint32(buf[PluginNameLen:], uint32(len(payload)))
		copy(buf[PluginNameLen+DataLenSize:], payload)
		return buf
	}
	if _, err := conn.Write(frame("idle-plg", "hello")); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	// 等数据被收下。
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rep.snapshot() != nil && len(rep.snapshot()) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := rep.snapshot(); len(got) != 1 {
		t.Fatalf("frame not reported: %v", got)
	}

	// 静默超过空闲阈值：服务端断开。
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	start := time.Now()
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("server should close an idle connection")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("idle close took %v, want ~200ms", elapsed)
	}
}

// TestConnKeepsAliveWhileSending 持续发帧的连接在空闲阈值内活跃，不被误断。
func TestConnKeepsAliveWhileSending(t *testing.T) {
	s, sock, rep := hsStartServer(t)
	restore := withShortDeadlines(200*time.Millisecond, 400*time.Millisecond)
	t.Cleanup(func() { s.Stop(); restore() })

	conn := dialSock(t, sock)
	defer conn.Close()

	name := "busy-plg"
	deadline := time.Now().Add(1500 * time.Millisecond)
	sent := 0
	for time.Now().Before(deadline) {
		payload := strings.Repeat("x", 64)
		buf := make([]byte, PluginNameLen+DataLenSize+len(payload))
		copy(buf, name)
		binary.BigEndian.PutUint32(buf[PluginNameLen:], uint32(len(payload)))
		copy(buf[PluginNameLen+DataLenSize:], payload)
		if _, err := conn.Write(buf); err != nil {
			t.Fatalf("connection closed while active: %v (sent=%d)", err, sent)
		}
		sent++
		time.Sleep(100 * time.Millisecond)
	}
	if sent == 0 || len(rep.snapshot()) == 0 {
		t.Fatal("no data captured")
	}
}
