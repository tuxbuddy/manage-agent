package sdk

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"google.golang.org/protobuf/proto"
)

// startFrameServer 起一个本地 Unix socket 服务端：统计连接数（accept 次数）
// 并把收到的每帧载荷投递到 frames 通道。返回路径、accept 计数读取函数与
// 停止函数。
func startFrameServer(t *testing.T, frames chan<- []byte) (sockPath string, accepts func() int, stop func()) {
	t.Helper()
	// macOS 的 unix socket 路径有 ~104 字节限制，用短临时目录。
	// macOS 的 unix socket 路径有 ~104 字节限制：t.TempDir() 会拼入测试名
	// 容易超长，这里用短前缀临时目录。
	dir, err := os.MkdirTemp("", "sdk")
	if err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sockPath = filepath.Join(dir, "s.sock")
	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var acceptCount int
	accepts = func() int { return acceptCount }
	done := make(chan struct{})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				select {
				case <-done:
					return
				default:
					continue
				}
			}
			acceptCount++
			go func() {
				defer conn.Close()
				// 首帧是 SDK 握手（issue #6）：应答 ack，不进入数据流。
				handleFirstFrame(t, conn, func(_ string, _ []byte) {})
				for {
					nameBuf := make([]byte, PluginNameLen)
					if _, err := io.ReadFull(conn, nameBuf); err != nil {
						return
					}
					lenBuf := make([]byte, 4)
					if _, err := io.ReadFull(conn, lenBuf); err != nil {
						return
					}
					dataLen := binary.BigEndian.Uint32(lenBuf)
					data := make([]byte, dataLen)
					if _, err := io.ReadFull(conn, data); err != nil {
						return
					}
					frames <- data
				}
			}()
		}
	}()
	stop = func() {
		close(done)
		listener.Close()
	}
	return sockPath, accepts, stop
}

// TestClient_ConnectionReuse（验收：高频小批量不再每条消息新建连接）：
// 多次推送复用同一条 Unix socket 连接。
func TestClient_ConnectionReuse(t *testing.T) {
	frames := make(chan []byte, 8)
	sockPath, accepts, stop := startFrameServer(t, frames)
	defer stop()

	orig := SocketPath
	SocketPath = sockPath
	defer func() { SocketPath = orig }()

	client := NewClient()
	for i := 0; i < 5; i++ {
		if err := client.sendFrame("plg", []byte("hello")); err != nil {
			t.Fatalf("push %d: %v", i, err)
		}
		<-frames
	}
	if got := accepts(); got != 1 {
		t.Fatalf("accepts = %d, want 1 (connection should be reused)", got)
	}
	_ = client.Close()
}

// TestClient_ReconnectAfterAgentRestart：agent 侧断开连接后，下一次推送
// 自动重连成功（长连接自愈）。服务端读完一帧立即关闭连接，模拟 agent 重启。
func TestClient_ReconnectAfterAgentRestart(t *testing.T) {
	dir, err := os.MkdirTemp("", "sdk")
	if err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "s.sock")
	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	orig := SocketPath
	SocketPath = sockPath
	defer func() { SocketPath = orig }()

	var acceptCount int32
	frames := make(chan string, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			atomic.AddInt32(&acceptCount, 1)
			go func() {
				// 首帧是 SDK 握手（issue #6）：应答 ack，不进入数据流。
				handleFirstFrame(t, conn, func(_ string, _ []byte) {})
				nameBuf := make([]byte, PluginNameLen)
				lenBuf := make([]byte, 4)
				if _, err := io.ReadFull(conn, nameBuf); err != nil {
					conn.Close()
					return
				}
				if _, err := io.ReadFull(conn, lenBuf); err != nil {
					conn.Close()
					return
				}
				data := make([]byte, binary.BigEndian.Uint32(lenBuf))
				if _, err := io.ReadFull(conn, data); err != nil {
					conn.Close()
					return
				}
				// 竞态修复：先断开再发布——客户端收到 frame1 时连接已确定关闭，
				// 下一次写必然 EPIPE 触发重连；原顺序（先发布后 Close）下，客户端的
				// 第二次写可能在 Close 前落地，帧永久丢失并挂死在 <-frames（CI 600s 超时）。
				conn.Close()
				frames <- strings.TrimRight(string(nameBuf), "\x00") + "|" + string(data)
			}()
		}
	}()

	client := NewClient()
	defer client.Close()
	if err := client.sendFrame("plg", []byte("first")); err != nil {
		t.Fatalf("push: %v", err)
	}
	if got := <-frames; got != "plg|first" {
		t.Fatalf("frame = %q", got)
	}

	// 连接已被服务端关闭：推送必须自动重连并成功。
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		if err := client.sendFrame("plg", []byte("after-restart")); err == nil {
			lastErr = nil
			break
		} else {
			lastErr = err
		}
		time.Sleep(20 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("push after disconnect: %v", lastErr)
	}
	var got string
	select {
	case got = <-frames:
	case <-time.After(5 * time.Second):
		t.Fatalf("second frame not received within 5s (accepts=%d)", atomic.LoadInt32(&acceptCount))
	}
	if got != "plg|after-restart" {
		t.Fatalf("frame = %q", got)
	}
	if atomic.LoadInt32(&acceptCount) < 2 {
		t.Fatalf("accepts = %d, want >= 2 (should have reconnected)", acceptCount)
	}
}

// TestPushMetricsDataBatch_ShardsAcrossFrames（验收：单次 >200KiB 的批量
// 上报自动分片，agent 侧逐帧收到完整数据；旧单帧行为不受影响）。
func TestPushMetricsDataBatch_ShardsAcrossFrames(t *testing.T) {
	frames := make(chan []byte, 64)
	sockPath, _, stop := startFrameServer(t, frames)
	defer stop()

	orig := SocketPath
	SocketPath = sockPath
	defer func() { SocketPath = orig }()

	// 每条 ~8KB、共 40 条 ≈ 320KB > 200KB：必须拆成 ≥2 帧。
	items := make([]*agent.MetricsData, 0, 40)
	for i := 0; i < 40; i++ {
		big := strings.Repeat("x", 8000) // 近似不可压的填充
		items = append(items, &agent.MetricsData{
			TsNs: uint64(1000 + i),
			Groups: []*agent.MetricGroup{
				{Metrics: []*agent.Metric{
					{StrValue: &big},
				}},
			},
		})
	}
	if err := PushMetricsDataBatch("batch-plg", "v2", map[string]string{"k": "v"}, items); err != nil {
		t.Fatalf("PushMetricsDataBatch: %v", err)
	}

	// 收齐所有帧（5s 静默窗内无新帧即视为收完）：每帧 ≤ MaxDataLen，
	// 条目总数完整（批量不允许丢条目）。
	deadline := time.After(2 * time.Second)
	var received [][][]byte
collect:
	for {
		select {
		case frame := <-frames:
			if len(frame) > MaxDataLen {
				t.Fatalf("frame %d size = %d > MaxDataLen", len(received), len(frame))
			}
			zr, err := zlib.NewReader(bytes.NewReader(frame))
			if err != nil {
				t.Fatalf("frame %d zlib: %v", len(received), err)
			}
			raw, err := io.ReadAll(zr)
			_ = zr.Close()
			if err != nil {
				t.Fatalf("frame %d read: %v", len(received), err)
			}
			var pd agent.PluginData
			if err := proto.Unmarshal(raw, &pd); err != nil {
				t.Fatalf("frame %d unmarshal: %v", len(received), err)
			}
			if pd.GetDataType() != agent.DataType_TMMetricsType {
				t.Fatalf("frame %d data type = %v", len(received), pd.GetDataType())
			}
			received = append(received, pd.GetData())
		case <-deadline:
			break collect
		}
	}
	total := 0
	for _, entries := range received {
		total += len(entries)
	}
	if total != len(items) {
		t.Fatalf("entries received = %d, want %d (batch must not lose items)", total, len(items))
	}
	if len(received) < 2 {
		t.Fatalf("frames = %d, want >= 2 for a >200KiB batch", len(received))
	}
}

// TestPushMetricsDataBatch_SingleItemTooLarge：单条目超限必须显式报错
// （无法在不破坏语义的前提下分片单条）。
func TestPushMetricsDataBatch_SingleItemTooLarge(t *testing.T) {
	orig := SocketPath
	SocketPath = filepath.Join(t.TempDir(), "none.sock")
	defer func() { SocketPath = orig }()

	big := strings.Repeat("y", MaxDataLen)
	err := PushMetricsDataBatch("plg", "v", nil, []*agent.MetricsData{{
		TsNs: 1,
		Groups: []*agent.MetricGroup{{Metrics: []*agent.Metric{
			{StrValue: &big},
		}}},
	}})
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("err = %v, want single-item-too-large error", err)
	}
}

// TestPushBatch_Validation：空名/超限帧在发送前被校验拒绝。
func TestPushBatch_Validation(t *testing.T) {
	client := NewClient()
	if err := client.PushBatch("", [][]byte{{'x'}}); err == nil {
		t.Fatalf("empty name must be rejected")
	}
	if err := client.PushBatch("plg", [][]byte{{'x'}, bytes.Repeat([]byte{'y'}, MaxDataLen+1)}); err == nil {
		t.Fatalf("oversize frame must be rejected")
	}
	if err := client.PushBatch("plg", [][]byte{nil}); err == nil {
		t.Fatalf("empty frame must be rejected")
	}
}

// TestClient_PushToNonexistentSocket 与包级 Push 的错误语义保持一致。
func TestClient_PushToNonexistentSocket(t *testing.T) {
	orig := SocketPath
	SocketPath = filepath.Join(t.TempDir(), "nonexistent.sock")
	defer func() { SocketPath = orig }()

	client := NewClient()
	err := client.sendFrame("plg", []byte("x"))
	if err == nil || !strings.Contains(err.Error(), "failed to connect") {
		t.Fatalf("err = %v, want failed-to-connect", err)
	}
	if _, err := os.Stat(SocketPath); !os.IsNotExist(err) {
		t.Fatalf("socket should not exist")
	}
}
