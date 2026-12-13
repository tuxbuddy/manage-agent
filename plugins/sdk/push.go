package sdk

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// 协议常量定义。
//
// 协议消息格式如下：
//
//	+----------------------+-----------------------+-------------------+
//	| 插件名 (PluginNameLen)| 数据长度 (4 字节大端)  | 数据 (变长)        |
//	+----------------------+-----------------------+-------------------+
const (
	// PluginNameLen 是协议中插件名字段的固定字节长度，不足部分用 0 填充。
	PluginNameLen = 64
	// DefaultSocketPath 是 manage-agent 监听的 Unix 域套接字默认路径。
	DefaultSocketPath = "/opt/manage-agent/var/chan.sock"
	// MaxDataLen 是单帧推送数据的最大字节数（200KB）。
	// 批量推送（PushBatch / PushMetricsDataBatch）会把多帧拆成 ≤ 该上限的
	// 多条消息，agent 侧逐帧转发，总量不受此限制。
	MaxDataLen = 200 * 1024
	// writeTimeout 是单次写帧的超时；agent 侧卡死时不能阻塞插件采集循环。
	writeTimeout = 10 * time.Second
)

// SocketPath 是当前用于连接 manage-agent 的 Unix 域套接字路径。
// 默认值为 DefaultSocketPath，导出该变量主要是为了在单元测试中
// 临时替换为临时目录下的 socket。
var SocketPath = DefaultSocketPath

// Client 是到 manage-agent 数据通道的推送客户端（issue #8）。
//
// 复用长连接：高频小批量推送不再每条消息新建 Unix socket；写失败自动
// 重连一次（agent 重启 / socket 重建后自愈）。零值可用，并发安全
// （内部互斥串行化写帧，帧本身是自描述的，不依赖跨帧状态）。
type Client struct {
	mu   sync.Mutex
	conn net.Conn
	path string // conn 建立时的 socket 路径；SocketPath 变更后强制重连
}

// NewClient 构造一个尚未连接的客户端，首次推送时惰性拨号。
func NewClient() *Client { return &Client{} }

var (
	defaultMu     sync.Mutex
	defaultClient *Client
)

// defaultSharedClient 返回包级共享客户端：包级 Push / PushMetricsData
// 走它复用长连接（向后兼容：Push 的入参、校验与线上帧格式都不变）。
func defaultSharedClient() *Client {
	defaultMu.Lock()
	defer defaultMu.Unlock()
	if defaultClient == nil {
		defaultClient = NewClient()
	}
	return defaultClient
}

// Push 将 data 通过 Unix 域套接字推送给本机 manage-agent。
//
// 入参校验规则：
//   - data 不可为空，且长度不能超过 MaxDataLen；
//   - pluginName 不可为空，且字节长度不能超过 PluginNameLen。
//
// 返回值：成功返回 nil；任一步骤失败均返回带上下文的错误。
func Push(pluginName string, data []byte) error {
	if len(data) == 0 {
		return fmt.Errorf("data is empty")
	}
	if len(data) > MaxDataLen {
		return fmt.Errorf("data is too long")
	}
	if len(pluginName) == 0 {
		return fmt.Errorf("plugin name is empty")
	}
	if len(pluginName) > PluginNameLen {
		return fmt.Errorf("plugin name is too long")
	}
	return defaultSharedClient().sendFrame(pluginName, data)
}

// PushBatch 将多帧已编码载荷（每帧 ≤ MaxDataLen，例如 zlib 压缩后的
// PluginData）按顺序推送给本机 manage-agent。帧之间相互独立，agent 侧
// 逐帧转发；总批量不受单帧上限约束。任一帧失败立即返回该错误
// （之前的帧已发出，不会重发）。
func (c *Client) PushBatch(pluginName string, frames [][]byte) error {
	if len(pluginName) == 0 {
		return fmt.Errorf("plugin name is empty")
	}
	if len(pluginName) > PluginNameLen {
		return fmt.Errorf("plugin name is too long")
	}
	for i, frame := range frames {
		if len(frame) == 0 {
			return fmt.Errorf("frame %d is empty", i)
		}
		if len(frame) > MaxDataLen {
			return fmt.Errorf("frame %d is too long: %d > %d", i, len(frame), MaxDataLen)
		}
	}
	for _, frame := range frames {
		if err := c.sendFrame(pluginName, frame); err != nil {
			return err
		}
	}
	return nil
}

// PushMetricsDataBatch 将多条指标数据封装为多个 PluginData 帧后批量推送
// （issue #8：60 秒诊断聚合批次可超过 200KB 单帧上限）。帧打包规则：
// 每帧一个 PluginData，其 Data 列表在序列化后不超过 MaxDataLen 的前提下
// 尽量装满；单个条目自身超限时返回错误（调用方应把大条目拆小）。
func PushMetricsDataBatch(pluginName string, version string, attr map[string]string, items []*agent.MetricsData) error {
	if len(items) == 0 {
		return fmt.Errorf("metric items is empty")
	}
	frames, err := buildMetricFrames(pluginName, version, attr, items)
	if err != nil {
		return err
	}
	return defaultSharedClient().PushBatch(pluginName, frames)
}

// maxFrameOverhead 是 PluginData 序列化后除去 Data 条目外的元数据预算
// （名字、版本、attr 等）；打包时为它预留空间。
const maxFrameOverhead = 2 * 1024

// buildMetricFrames 把指标条目打包成 ≤ MaxDataLen 的多帧。
func buildMetricFrames(pluginName, version string, attr map[string]string, items []*agent.MetricsData) ([][]byte, error) {
	attrWithUuid := make(map[string]string, len(attr)+1)
	for k, v := range attr {
		attrWithUuid[k] = v
	}
	attrWithUuid["uuid"] = getUuid()

	var frames [][]byte
	var current *agent.PluginData
	var currentSize int
	flush := func() error {
		if current == nil || len(current.Data) == 0 {
			return nil
		}
		raw, err := proto.Marshal(current)
		if err != nil {
			return fmt.Errorf("failed to marshal plugin data: %v", err)
		}
		compressed, err := zlibCompress(raw)
		if err != nil {
			return fmt.Errorf("failed to compress metric data: %v", err)
		}
		frames = append(frames, compressed)
		current = nil
		currentSize = 0
		return nil
	}
	for i, item := range items {
		if item == nil {
			continue
		}
		entry, err := proto.Marshal(item)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal metric data (item %d): %v", i, err)
		}
		if len(entry)+maxFrameOverhead > MaxDataLen {
			return nil, fmt.Errorf("metric item %d is too large: %d bytes (limit %d-%d); split it into smaller entries",
				i, len(entry), MaxDataLen, maxFrameOverhead)
		}
		if current == nil {
			current = &agent.PluginData{
				Name:     pluginName,
				Version:  version,
				Attr:     attrWithUuid,
				DataType: agent.DataType_TMMetricsType,
			}
			currentSize = maxFrameOverhead
		}
		// proto 输出中每个条目除自身字节外还有少量 tag/长度前缀开销，
		// 预留余量后再按序列化后的总大小判定。
		if currentSize+len(entry) > MaxDataLen-256 {
			if err := flush(); err != nil {
				return nil, err
			}
			current = &agent.PluginData{
				Name:     pluginName,
				Version:  version,
				Attr:     attrWithUuid,
				DataType: agent.DataType_TMMetricsType,
			}
			currentSize = maxFrameOverhead
		}
		current.Data = append(current.Data, entry)
		// 用真实序列化大小校准预算（tag 开销按每条目 16 字节估算）。
		raw, err := proto.Marshal(current)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal plugin data: %v", err)
		}
		currentSize = len(raw) + 16
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return frames, nil
}

// sendFrame 通过长连接发送一帧；连接失效时自动重连一次再试。
// 调用方保证 data ≤ MaxDataLen 且 pluginName 合法。
func (c *Client) sendFrame(pluginName string, data []byte) error {
	msg := buildMessage(pluginName, data)
	c.mu.Lock()
	defer c.mu.Unlock()
	// SocketPath 被切换（测试/多 agent 场景）时强制重连。
	if c.conn != nil && c.path != SocketPath {
		c.closeLocked()
	}
	if c.conn == nil {
		if err := c.dialLocked(); err != nil {
			return err
		}
	}
	// 写超时保护：agent 侧卡死时 Write 不能无限阻塞插件的采集循环。
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		c.closeLocked()
		return fmt.Errorf("failed to set write deadline: %v", err)
	}
	if _, err := c.conn.Write(msg); err != nil {
		// 长连接失效（agent 重启 / socket 重建）：重连一次再试。
		c.closeLocked()
		if err := c.dialLocked(); err != nil {
			return err
		}
		if err := c.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
			c.closeLocked()
			return fmt.Errorf("failed to set write deadline: %v", err)
		}
		if _, err := c.conn.Write(msg); err != nil {
			c.closeLocked()
			return fmt.Errorf("failed to send data, plugin name: '%s', error: '%v'", pluginName, err)
		}
	}
	return nil
}

// dialLocked 按 SocketPath 建立连接。
func (c *Client) dialLocked() error {
	conn, err := net.Dial("unix", SocketPath)
	if err != nil {
		return fmt.Errorf("failed to connect to %s: %v", SocketPath, err)
	}
	c.conn = conn
	c.path = SocketPath
	return nil
}

// closeLocked 关闭并清理当前连接。
func (c *Client) closeLocked() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.path = ""
	}
}

// Close 主动关闭长连接（插件退出时调用；不调用也不泄漏——下一次写失败
// 会自动重连）。
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeLocked()
	return nil
}

// buildMessage 按协议格式将插件名和数据序列化为字节切片。
//
// 返回的消息布局为：[64 字节插件名(不足补 0)] + [4 字节大端数据长度] + [数据]。
// 当 pluginName 超过 PluginNameLen 时仅保留前 PluginNameLen 个字节，
// 调用方应在调用前自行校验长度。
func buildMessage(pluginName string, data []byte) []byte {
	// 64字节插件名（不足补0）+ 4字节数据长度 + 数据
	buf := make([]byte, PluginNameLen+4+len(data))
	copy(buf[:PluginNameLen], pluginName)
	binary.BigEndian.PutUint32(buf[PluginNameLen:PluginNameLen+4], uint32(len(data)))
	copy(buf[PluginNameLen+4:], data)
	return buf
}

// PushMetricsData 将指标数据封装为 PluginData 并经 zlib 压缩后推送给 manage-agent。
//
// 参数：
//   - pluginName: 插件名，会作为协议头部插件名字段，同时填入 PluginData.Name；
//   - version:    插件版本号，填入 PluginData.Version；
//   - metricData: 待上报的指标数据，将被 protobuf 序列化后放入 PluginData.Data。
//
// 返回值：成功返回 nil；序列化、压缩或网络发送任一环节失败均返回带上下文的错误。
func PushMetricsData(pluginName string, version string, attr map[string]string, metricData *agent.MetricsData) error {
	data, err := proto.Marshal(metricData)
	if err != nil {
		return fmt.Errorf("failed to marshal metric data: %v", err)
	}

	// 不修改调用方传入的 attr，构造包含 uuid 的新 map 用于上报，
	// 避免调用方复用该 map 时残留 uuid 或被意外篡改。
	attrWithUuid := make(map[string]string, len(attr)+1)
	for k, v := range attr {
		attrWithUuid[k] = v
	}
	attrWithUuid["uuid"] = getUuid()

	plgData := &agent.PluginData{
		Name:     pluginName,
		Version:  version,
		Attr:     attrWithUuid,
		DataType: agent.DataType_TMMetricsType,
		Data:     [][]byte{data},
	}

	plgDataInBytes, err := proto.Marshal(plgData)
	if err != nil {
		return fmt.Errorf("failed to marshal plugin data: %v", err)
	}

	// zlib压缩
	compressedData, err := zlibCompress(plgDataInBytes)
	if err != nil {
		return fmt.Errorf("failed to compress metric data: %v", err)
	}

	return Push(pluginName, compressedData)
}

// zlibCompress 使用 zlib 默认压缩级别对 input 进行压缩，并返回压缩后的字节切片。
// 当写入或关闭 zlib.Writer 出错时返回相应错误。
func zlibCompress(input []byte) ([]byte, error) {
	var in bytes.Buffer
	w := zlib.NewWriter(&in)
	if _, err := w.Write(input); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return in.Bytes(), nil
}

func getUuid() string {
	data, err := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if err != nil {
		data, _ = os.ReadFile("/etc/machine-id")
	}
	if len(data) > 0 {
		return strings.TrimSpace(string(data))
	}
	return "unknown"
}
