package httpreport

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"google.golang.org/protobuf/proto"
)

// 插件遥测分级管道（issue #8）。
//
// eBPF Sensor 等插件会产出三类价值与体量完全不同的数据，共用「丢最旧」
// 单队列时，控制面短暂不可用就会把最关键的 OOM / 异常退出证据挤掉。
// 按插件的 PluginData.DataType 分流到三个独立的通道：
//
//   - metrics（指标）：内存有界队列，允许按水位丢最旧并计数——指标
//     可聚合，新值更有价值；
//   - events（事件）：内存队列 + 磁盘 spool（<data_dir>/telemetry/spool），
//     队列满或上传失败都落盘补发，重启/断链不丢，原始时间戳随载荷保留；
//   - artifacts（制品）：TMByte/TsByte 透传字节流（火焰图/profile 等），
//     同样走磁盘 spool；分片上传元数据+引用是后续工作（见
//     docs/telemetry-pipeline.md §差距），当前保证不丢。
//
// 上传通道按级隔离（每级独立 goroutine、独立超时）：大指标批次不再
// 阻塞关键事件上报。

// telemetryTier 是遥测分级。
type telemetryTier string

const (
	tierMetrics   telemetryTier = "metrics"
	tierEvents    telemetryTier = "events"
	tierArtifacts telemetryTier = "artifacts"
)

// bpf-event/v1 类型化遥测的 data_type（对齐 manage-service
// internal/app/plugindata/typed.go 白名单；旧 plugin.proto 的 DataType
// 枚举尚未分配这两值，节点侧按整数转换）：
//   - 41 = 直方图批次（record=histogram 产物）；
//   - 42 = 内核事件（bpf-event/v1 契约事件）。
const (
	dataTypeBPFHistogram   agent.DataType = 41
	dataTypeBPFKernelEvent agent.DataType = 42
	dataTypeRelayOpenEvent agent.DataType = 43
)

// telemetryMaxDecoded 是分类时 zlib 解压+反序列化的载荷上限，防止恶意
// 或损坏的压缩包撑爆内存。
const telemetryMaxDecoded = 4 << 20

// classifyTelemetry 把一条插件载荷分流到对应层级。
// 解析失败（非 zlib / 非 PluginData）按 metrics 处理——历史插件全部
// 走该形态，不能因为分类失败而改变丢弃策略。
func classifyTelemetry(data []byte) telemetryTier {
	switch decodePluginDataType(data) {
	case agent.DataType_TMLogsType, agent.DataType_OTLPLogsType,
		dataTypeBPFHistogram, dataTypeBPFKernelEvent, dataTypeRelayOpenEvent:
		// bpf 直方图/内核事件是低频高诊断价值证据，必须走 events 级
		// （队列 + 磁盘 spool 补发，断链不丢、原始 observed_at 保留）。
		// 它们封装为 PluginData 而非 TMLogs，历史实现会误落入 metrics
		// 内存队列（满则丢最旧）——这里显式归入 events 级。
		return tierEvents
	case agent.DataType_TMByteType, agent.DataType_TMTsByteType:
		return tierArtifacts
	default:
		return tierMetrics
	}
}

// telemetryTierForDataType 把已知 DataType 映射到层级（与 classifyTelemetry
// 同口径）：供打包时已知类型的调用方（bpf stream 批次，#122）带外传入，
// 免掉「自己压缩 → 再解压分类」的重复开销。
func telemetryTierForDataType(dt agent.DataType) telemetryTier {
	switch dt {
	case agent.DataType_TMLogsType, agent.DataType_OTLPLogsType,
		dataTypeBPFHistogram, dataTypeBPFKernelEvent, dataTypeRelayOpenEvent:
		return tierEvents
	case agent.DataType_TMByteType, agent.DataType_TMTsByteType:
		return tierArtifacts
	default:
		return tierMetrics
	}
}

// decodePluginDataType 解出载荷的 DataType；任何失败返回 0（Unspecified）。
// 先走前缀快扫（#122），失败再整包解压+反序列化兜底。
func decodePluginDataType(data []byte) agent.DataType {
	if dt, ok := decodePluginDataTypeFast(data); ok {
		return dt
	}
	zr, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return 0
	}
	raw, err := io.ReadAll(io.LimitReader(zr, telemetryMaxDecoded))
	_ = zr.Close()
	if err != nil {
		return 0
	}
	var pd agent.PluginData
	if err := proto.Unmarshal(raw, &pd); err != nil {
		return 0
	}
	return pd.GetDataType()
}

// telemetryTypeScanWindow 是 DataType 快扫解压的前缀长度：PluginData 里
// data_type 是 field 10，排在 name/version/attr/ip 等小头部之后、data
// （field 11）大载荷之前，16KB 前缀足够覆盖头部。
const telemetryTypeScanWindow = 16 << 10

// decodePluginDataTypeFast 只解压 zlib 流的前缀并顺序扫 protobuf tag 到
// data_type（field 10，varint），不做整包解压与反序列化（#122：分类每条
// 载荷都跑，300 条小指标此前 55.7µs/229KB 垃圾）。扫描失败/截断返回
// (0, false)，调用方回落整包解析，行为与历史一致。
func decodePluginDataTypeFast(data []byte) (agent.DataType, bool) {
	zr, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return 0, false
	}
	window := make([]byte, telemetryTypeScanWindow)
	n, _ := io.ReadFull(zr, window) // 不足 16KB 的载荷读满即 ErrUnexpectedEOF，用已读部分
	_ = zr.Close()
	return scanPluginDataTypeTag(window[:n])
}

// scanPluginDataTypeTag 在已解压的 protobuf 字节里顺序扫 tag：跳过其它
// 字段，命中 field 10 的 varint 返回其值。数据不足以跳过某个 length-delim
// 字段时返回 (0, false)。
func scanPluginDataTypeTag(raw []byte) (agent.DataType, bool) {
	i := 0
	for i < len(raw) {
		tag, n := binary.Uvarint(raw[i:])
		if n <= 0 {
			return 0, false
		}
		i += n
		fieldNum, wireType := tag>>3, tag&0x7
		if fieldNum == 10 && wireType == 0 {
			// proto varint 不是 zigzag：枚举值按无符号变长解码
			//（负数枚举会被编码成 10 字节 varint，Uvarint 后强转 int32）。
			v, n := binary.Uvarint(raw[i:])
			if n <= 0 {
				return 0, false
			}
			return agent.DataType(int32(v)), true
		}
		switch wireType {
		case 0: // varint
			_, n := binary.Uvarint(raw[i:])
			if n <= 0 {
				return 0, false
			}
			i += n
		case 1: // 64-bit fixed
			i += 8
		case 5: // 32-bit fixed
			i += 4
		case 2: // length-delim
			l, n := binary.Uvarint(raw[i:])
			if n <= 0 || l > uint64(len(raw)-i-n) {
				return 0, false
			}
			i += n + int(l)
		default:
			return 0, false
		}
	}
	return 0, false
}
