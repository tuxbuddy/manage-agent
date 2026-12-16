package httpreport

import (
	"bytes"
	"compress/zlib"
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

// decodePluginDataType 解出载荷的 DataType；任何失败返回 0（Unspecified）。
func decodePluginDataType(data []byte) agent.DataType {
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
