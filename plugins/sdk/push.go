package sdk

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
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
	// MaxDataLen 是单次推送数据的最大字节数（200KB）。
	MaxDataLen = 200 * 1024
)

// SocketPath 是当前用于连接 manage-agent 的 Unix 域套接字路径。
// 默认值为 DefaultSocketPath，导出该变量主要是为了在单元测试中
// 临时替换为临时目录下的 socket。
var SocketPath = DefaultSocketPath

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

	msg := buildMessage(pluginName, data)
	conn, err := net.Dial("unix", SocketPath)
	if err != nil {
		return fmt.Errorf("failed to connect to %s: %v", SocketPath, err)
	}
	defer conn.Close()

	// 写超时保护：agent 侧卡死时 Write 不能无限阻塞插件的采集循环。
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err = conn.Write(msg)
	if err != nil {
		return fmt.Errorf("failed to send data, plugin name: '%s', error: '%v'", pluginName, err)
	} else {
		fmt.Printf("send data success, name: '%s', size: %d\n", pluginName, len(data))
	}

	return nil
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
