package relay

import (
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
