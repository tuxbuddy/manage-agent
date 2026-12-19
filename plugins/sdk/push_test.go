package sdk

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"google.golang.org/protobuf/proto"
)

func TestBuildMessage(t *testing.T) {
	tests := []struct {
		name       string
		pluginName string
		data       []byte
	}{
		{"ascii name", "heartbeat", []byte("hello world")},
		{"chinese name", "测试", []byte("data")},
		{"empty name", "", []byte("payload")},
		{"max length name", strings.Repeat("a", PluginNameLen), []byte("x")},
		{"name exceeds 64 bytes", strings.Repeat("b", PluginNameLen+10), []byte("y")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := buildMessage(tt.pluginName, tt.data)

			expectedLen := PluginNameLen + 4 + len(tt.data)
			if len(msg) != expectedLen {
				t.Fatalf("message length = %d, want %d", len(msg), expectedLen)
			}

			nameField := msg[:PluginNameLen]
			nameBytes := []byte(tt.pluginName)
			copyLen := len(nameBytes)
			if copyLen > PluginNameLen {
				copyLen = PluginNameLen
			}
			for i := 0; i < copyLen; i++ {
				if nameField[i] != nameBytes[i] {
					t.Errorf("name byte[%d] = %d, want %d", i, nameField[i], nameBytes[i])
				}
			}
			for i := copyLen; i < PluginNameLen; i++ {
				if nameField[i] != 0 {
					t.Errorf("padding byte[%d] = %d, want 0", i, nameField[i])
				}
			}

			dataLen := binary.BigEndian.Uint32(msg[PluginNameLen : PluginNameLen+4])
			if dataLen != uint32(len(tt.data)) {
				t.Errorf("data length field = %d, want %d", dataLen, len(tt.data))
			}

			if string(msg[PluginNameLen+4:]) != string(tt.data) {
				t.Errorf("data = %q, want %q", msg[PluginNameLen+4:], tt.data)
			}
		})
	}
}

func TestPush_EmptyData(t *testing.T) {
	err := Push("test", nil)
	if err == nil || err.Error() != "data is empty" {
		t.Errorf("Push(nil) error = %v, want 'data is empty'", err)
	}

	err = Push("test", []byte{})
	if err == nil || err.Error() != "data is empty" {
		t.Errorf("Push([]byte{}) error = %v, want 'data is empty'", err)
	}
}

func TestPush_EmptyPluginName(t *testing.T) {
	err := Push("", []byte("hello"))
	if err == nil || err.Error() != "plugin name is empty" {
		t.Errorf("Push(empty name) error = %v, want 'plugin name is empty'", err)
	}
}

func TestPush_PluginNameTooLong(t *testing.T) {
	longName := strings.Repeat("a", PluginNameLen+1)
	err := Push(longName, []byte("hello"))
	if err == nil || err.Error() != "plugin name is too long" {
		t.Errorf("Push(long name) error = %v, want 'plugin name is too long'", err)
	}
}

func TestPush_DataTooLong(t *testing.T) {
	bigData := make([]byte, MaxDataLen+1)
	err := Push("test", bigData)
	if err == nil || err.Error() != "data is too long" {
		t.Errorf("Push(too long) error = %v, want 'data is too long'", err)
	}
}

func TestPush_NoServer(t *testing.T) {
	origPath := SocketPath
	SocketPath = t.TempDir() + "/nonexistent.sock"
	defer func() { SocketPath = origPath }()

	err := Push("test", []byte("hello"))
	if err == nil {
		t.Fatal("Push should fail when no server is listening")
	}
	if !strings.Contains(err.Error(), "failed to connect") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestPush_EndToEnd(t *testing.T) {
	sockPath := t.TempDir() + "/test.sock"
	origPath := SocketPath
	SocketPath = sockPath
	defer func() { SocketPath = origPath }()

	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("Failed to listen: %v", err)
	}
	defer listener.Close()

	type received struct {
		pluginName string
		data       []byte
		err        error
	}
	ch := make(chan received, 1)

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			ch <- received{err: err}
			return
		}
		defer conn.Close()

		// 首帧是 SDK 握手（issue #6）：应答 ack，再读一条数据帧。
		ackHandshakeThen(t, conn, func(name string, data []byte) {
			ch <- received{pluginName: name, data: data}
		})
	}()

	if err := Push("测试", []byte("hello world")); err != nil {
		t.Fatalf("Push failed: %v", err)
	}

	r := <-ch
	if r.err != nil {
		t.Fatalf("Server receive error: %v", r.err)
	}
	if r.pluginName != "测试" {
		t.Errorf("pluginName = %q, want %q", r.pluginName, "测试")
	}
	if string(r.data) != "hello world" {
		t.Errorf("data = %q, want %q", r.data, "hello world")
	}
}

// TestZlibCompress 校验 zlibCompress 输出可以被标准库 zlib.Reader 还原为原始字节。
func TestZlibCompress(t *testing.T) {
	cases := [][]byte{
		[]byte("hello world"),
		[]byte(""),
		bytes.Repeat([]byte("A"), 1024),
		[]byte("中文 + symbols !@#$%^&*()"),
	}

	for i, input := range cases {
		compressed, err := zlibCompress(input)
		if err != nil {
			t.Fatalf("case %d: zlibCompress error: %v", i, err)
		}

		r, err := zlib.NewReader(bytes.NewReader(compressed))
		if err != nil {
			t.Fatalf("case %d: zlib.NewReader error: %v", i, err)
		}
		got, err := io.ReadAll(r)
		_ = r.Close()
		if err != nil {
			t.Fatalf("case %d: read decompressed data error: %v", i, err)
		}
		if !bytes.Equal(got, input) {
			t.Errorf("case %d: round trip mismatch. got %q, want %q", i, got, input)
		}
	}
}

// TestPushMetricsData_EndToEnd 启动一个本地 Unix socket 服务端，验证
// PushMetricsData 发送的数据经 zlib 解压、protobuf 反序列化后能够还原为原始 MetricsData。
func TestPushMetricsData_EndToEnd(t *testing.T) {
	// 注意：Unix socket 路径在 macOS/部分平台上有 ~104 字节长度限制，
	// 直接拼接 t.TempDir() 容易超长，因此使用短文件名。
	sockPath := t.TempDir() + "/m.sock"
	origPath := SocketPath
	SocketPath = sockPath
	defer func() { SocketPath = origPath }()

	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("Failed to listen: %v", err)
	}
	defer listener.Close()

	type received struct {
		pluginName string
		payload    []byte
		err        error
	}
	ch := make(chan received, 1)

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			ch <- received{err: err}
			return
		}
		defer conn.Close()

		// 首帧是 SDK 握手（issue #6）：应答 ack，再读一条数据帧。
		ackHandshakeThen(t, conn, func(name string, data []byte) {
			ch <- received{pluginName: name, payload: data}
		})
	}()

	pluginName := "unit_test_plugin"
	version := "v1.2.3"
	metricData := &agent.MetricsData{
		TsNs: 1234567890,
		Groups: []*agent.MetricGroup{
			{Metrics: []*agent.Metric{}},
		},
	}

	if err := PushMetricsData(pluginName, version, map[string]string{}, metricData); err != nil {
		t.Fatalf("PushMetricsData failed: %v", err)
	}

	r := <-ch
	if r.err != nil {
		t.Fatalf("server receive error: %v", r.err)
	}
	if r.pluginName != pluginName {
		t.Errorf("pluginName = %q, want %q", r.pluginName, pluginName)
	}

	// 解压 zlib
	zr, err := zlib.NewReader(bytes.NewReader(r.payload))
	if err != nil {
		t.Fatalf("zlib.NewReader error: %v", err)
	}
	plgBytes, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		t.Fatalf("read decompressed data error: %v", err)
	}

	// 反序列化 PluginData
	var plgData agent.PluginData
	if err := proto.Unmarshal(plgBytes, &plgData); err != nil {
		t.Fatalf("unmarshal PluginData error: %v", err)
	}
	if plgData.Name != pluginName {
		t.Errorf("PluginData.Name = %q, want %q", plgData.Name, pluginName)
	}
	if plgData.Version != version {
		t.Errorf("PluginData.Version = %q, want %q", plgData.Version, version)
	}
	if plgData.DataType != agent.DataType_TMMetricsType {
		t.Errorf("PluginData.DataType = %v, want %v", plgData.DataType, agent.DataType_TMMetricsType)
	}
	if len(plgData.Data) != 1 {
		t.Fatalf("PluginData.Data len = %d, want 1", len(plgData.Data))
	}

	// 反序列化内层 MetricsData，并与原始数据比较
	var got agent.MetricsData
	if err := proto.Unmarshal(plgData.Data[0], &got); err != nil {
		t.Fatalf("unmarshal MetricsData error: %v", err)
	}
	if got.TsNs != metricData.TsNs {
		t.Errorf("MetricsData.TsNs = %d, want %d", got.TsNs, metricData.TsNs)
	}
	if len(got.Groups) != len(metricData.Groups) {
		t.Errorf("MetricsData.Groups len = %d, want %d", len(got.Groups), len(metricData.Groups))
	}
}

// TestPushMetricsData_NoServer 验证当无服务端监听时，PushMetricsData 会返回连接错误。
func TestPushMetricsData_NoServer(t *testing.T) {
	origPath := SocketPath
	SocketPath = t.TempDir() + "/nonexistent.sock"
	defer func() { SocketPath = origPath }()

	err := PushMetricsData("plg", "v0", map[string]string{}, &agent.MetricsData{TsNs: 1})
	if err == nil {
		t.Fatal("PushMetricsData should fail when no server is listening")
	}
	if !strings.Contains(err.Error(), "failed to connect") {
		t.Errorf("unexpected error: %v", err)
	}
}

// BenchmarkBuildMetricFrames 单帧 2000 条小指标的打包耗时（#122）：此前
// 每追加一条就整帧重新 marshal（O(N²)，实测 8.17ms / 41.8MB 分配），
// 改为增量预算后应近似线性（<1ms 量级）。
func BenchmarkBuildMetricFrames(b *testing.B) {
	items := make([]*agent.MetricsData, 0, 2000)
	for i := 0; i < 2000; i++ {
		val := float64(i)
		items = append(items, &agent.MetricsData{
			TsNs: uint64(1000 + i),
			Groups: []*agent.MetricGroup{
				{Metrics: []*agent.Metric{
					{Name: "probe.metric", NumValue: &val},
				}},
			},
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := buildMetricFrames("bench-plg", "v1", nil, items); err != nil {
			b.Fatalf("buildMetricFrames: %v", err)
		}
	}
}

// TestBuildMetricFramesIncrementalBudget（#122）：增量预算打包后每帧仍是
// 合法的 PluginData（解压后条目总数完整、可正常反序列化），分帧行为与
// 整帧 marshal 口径一致（单帧 ≤ MaxDataLen）。
func TestBuildMetricFramesIncrementalBudget(t *testing.T) {
	items := make([]*agent.MetricsData, 0, 2000)
	for i := 0; i < 2000; i++ {
		val := float64(i)
		items = append(items, &agent.MetricsData{
			TsNs: uint64(1000 + i),
			Groups: []*agent.MetricGroup{
				{Metrics: []*agent.Metric{
					{Name: "probe.metric", NumValue: &val},
				}},
			},
		})
	}
	frames, err := buildMetricFrames("inc-plg", "v1", nil, items)
	if err != nil {
		t.Fatalf("buildMetricFrames: %v", err)
	}
	if len(frames) == 0 {
		t.Fatal("no frames produced")
	}
	total := 0
	for i, frame := range frames {
		zr, err := zlib.NewReader(bytes.NewReader(frame))
		if err != nil {
			t.Fatalf("frame %d: open zlib: %v", i, err)
		}
		raw, err := io.ReadAll(zr)
		_ = zr.Close()
		if err != nil {
			t.Fatalf("frame %d: read zlib: %v", i, err)
		}
		var pd agent.PluginData
		if err := proto.Unmarshal(raw, &pd); err != nil {
			t.Fatalf("frame %d: unmarshal: %v", i, err)
		}
		if len(raw) > MaxDataLen {
			t.Fatalf("frame %d marshaled size %d exceeds MaxDataLen %d", i, len(raw), MaxDataLen)
		}
		total += len(pd.Data)
	}
	if total != len(items) {
		t.Fatalf("entries across frames = %d, want %d", total, len(items))
	}
}
