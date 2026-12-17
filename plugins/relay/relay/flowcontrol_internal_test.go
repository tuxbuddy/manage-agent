package relay

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
)

// TestWriteResponseUsesOpenTimeout：OPEN 应答帧写阻塞上限收口到节点 open_timeout（不再是固定 5s）。
func TestWriteResponseUsesOpenTimeout(t *testing.T) {
	n := &Node{cfg: config.Config{Limits: config.Limits{OpenTimeoutMs: 80}}}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	start := time.Now()
	err := n.writeResponse(client, OpenResponse{V: ProtocolVersion, OK: true})
	if err == nil {
		t.Fatal("writeResponse on unconsumed net.Pipe succeeded, want deadline error")
	}
	elapsed := time.Since(start)
	if elapsed < 50*time.Millisecond || elapsed > 900*time.Millisecond {
		t.Fatalf("writeResponse elapsed = %s, want ~80ms open_timeout", elapsed)
	}
}

// TestPipeLimiterWaitCanceledOnStreamClose：空闲关闭取消 stream context 后，阻塞在令牌桶等待中的
// Read 必须立即返回，而不是继续 sleep 到原定令牌耗尽（极端低带宽场景）。
func TestPipeLimiterWaitCanceledOnStreamClose(t *testing.T) {
	limiter := newRateLimiter(0.001) // 125 B/s；1024B 块需等待约 8s
	if limiter == nil {
		t.Fatal("rateLimiter should be created for positive bandwidth")
	}
	limiter.tokens = 0 // 无初始令牌，确保 Read 进入等待
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_, _ = server.Write(make([]byte, 1024))
	}()
	ctx, cancel := context.WithCancel(context.Background())
	pc := &pipeConn{rwc: client, limiter: limiter, ctx: ctx}
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 1024)
		_, err := pc.Read(buf)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Read after cancel returned nil error")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Read still blocked in limiter wait after stream context canceled")
	}
}
