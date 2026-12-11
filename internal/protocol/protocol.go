// Package protocol 实现受管节点与网关之间的二进制帧协议。
//
// 帧布局（固定 12 字节帧头 + 变长 payload）：
//
//	+-------+--------+------+-----+-------+---------+
//	| magic | length | type | ver | seqid | payload |
//	|  2B   |   4B   |  1B  | 1B  |  4B   |    NB   |
//	+-------+--------+------+-----+-------+---------+
//
// 各字段均为大端序。length 是含帧头在内的整帧总长；seqid 用于把响应帧
// 匹配回发起它的请求帧；payload 为 protobuf 或 JSON 编码的业务数据，
// 协议层不解释其内容。
//
// 帧类型按段划分：0x0x 基础/控制段、0x10-0x17 大数据拉取段、
// 0x20-0x2F 管理命令段、0x30-0x3F 物料代理段，0xFF 为错误帧。
package protocol

// HeaderSize 是帧头的固定字节长度。
const HeaderSize = 12

// Magic 是帧头魔数，用于快速识别本协议的帧（"OC" 两字节）。
const Magic uint16 = 0x4F43

// ProtocolVersion 是当前使用的协议版本。
const ProtocolVersion uint8 = 0x01

// MaxFrameSize 是单帧允许的最大字节数（8 MB）。
const MaxFrameSize uint32 = 8 * 1024 * 1024

// ControlFrameMaxPayloadSize 是控制类帧允许的最大 payload（256 KB）。
const ControlFrameMaxPayloadSize uint32 = 256 * 1024

// FrameType 标识帧承载的业务类型。
type FrameType uint8

const (
	// TypeHeartbeat agent 上行心跳。
	TypeHeartbeat FrameType = 0x01
	// TypeRegister agent 上行注册。
	TypeRegister FrameType = 0x02
	// TypeTaskPush 网关下行任务。
	TypeTaskPush FrameType = 0x03
	// TypeFileReq agent 上行文件分块请求。
	TypeFileReq FrameType = 0x04
	// TypeFileResp 网关下行文件分块响应。
	TypeFileResp FrameType = 0x05
	// TypeDataSmall agent 上行小数据（≤64KB）。
	TypeDataSmall FrameType = 0x06
	// TypeCertRenew agent 上行证书续签请求。
	TypeCertRenew FrameType = 0x08
	// TypeDataSmallResp 网关下行小数据确认。
	TypeDataSmallResp FrameType = 0x0A
	// TypeRegisterResp 网关下行注册结果（成功与业务失败都走此帧）。
	TypeRegisterResp FrameType = 0x0B
	// TypeCertRenewResp 网关下行证书续签结果。
	TypeCertRenewResp FrameType = 0x0C

	// 0x10-0x17 为大数据拉取段。
	//
	// 上行：0x10、0x13；下行：0x11、0x12、0x14、0x15、0x16；双向：0x17。

	// TypeDataReqNew agent 上行，发起或恢复一次大数据会话。
	TypeDataReqNew FrameType = 0x10
	// TypeDataReqNewResp 网关下行，返回会话建立结果与首个分片描述符。
	TypeDataReqNewResp FrameType = 0x11
	// TypeDataRequireFrag 网关下行，按描述符索取指定分片（乱序/重传）。
	TypeDataRequireFrag FrameType = 0x12
	// TypeDataUploadFrag agent 上行，携带单个分片。
	TypeDataUploadFrag FrameType = 0x13
	// TypeDataUploadFragResp 网关下行，单个分片的确认。
	TypeDataUploadFragResp FrameType = 0x14
	// TypeDataFinish 网关下行，表示会话已成功结束。
	TypeDataFinish FrameType = 0x15
	// TypeDataRestart 网关下行，要求 agent 从首片重新开始。
	TypeDataRestart FrameType = 0x16
	// TypeDataError 双向，通告当前会话的终止性错误。
	TypeDataError FrameType = 0x17

	// 0x20-0x2F 为管理命令段。

	// TypeCmdUpgrade 网关下行，请求升级 agent 二进制。
	TypeCmdUpgrade FrameType = 0x20
	// TypeCmdConfigPush 网关下行，下发配置。
	TypeCmdConfigPush FrameType = 0x21
	// TypeCmdConfigFetch 网关下行，要求上报当前配置。
	TypeCmdConfigFetch FrameType = 0x22
	// TypeCmdRestart 网关下行，重启 agent 进程。
	TypeCmdRestart FrameType = 0x23
	// TypeCmdAck agent 上行，对任意命令帧的确认。
	TypeCmdAck FrameType = 0x2F

	// 0x30-0x3F 为物料代理段。
	//
	// 下载族：0x30/0x31、0x32/0x33；上传族：0x34/0x35、0x36/0x37、0x38/0x39；
	// 双向：0x3F；0x3A-0x3E 保留禁用。

	// TypeArtifactGetMeta agent 上行，按摘要查询物料元信息。
	TypeArtifactGetMeta FrameType = 0x30
	// TypeArtifactGetMetaResp 网关下行，返回物料元信息。
	TypeArtifactGetMetaResp FrameType = 0x31
	// TypeArtifactChunkReq agent 上行，请求物料的某段字节。
	TypeArtifactChunkReq FrameType = 0x32
	// TypeArtifactChunkResp 网关下行，返回物料分块。
	TypeArtifactChunkResp FrameType = 0x33
	// TypeArtifactPutMeta agent 上行，开启一次分块上传会话。
	TypeArtifactPutMeta FrameType = 0x34
	// TypeArtifactPutMetaResp 网关下行，返回上传令牌。
	TypeArtifactPutMetaResp FrameType = 0x35
	// TypeArtifactChunkPut agent 上行，携带上传分块。
	TypeArtifactChunkPut FrameType = 0x36
	// TypeArtifactChunkPutResp 网关下行，上传分块确认。
	TypeArtifactChunkPutResp FrameType = 0x37
	// TypeArtifactPutFinish agent 上行，结束上传会话。
	TypeArtifactPutFinish FrameType = 0x38
	// TypeArtifactPutFinishResp 网关下行，返回封存结果与最终摘要。
	TypeArtifactPutFinishResp FrameType = 0x39
	// TypeArtifactError 双向，物料操作的终止性错误。
	TypeArtifactError FrameType = 0x3F

	// TypeError 错误响应帧。
	TypeError FrameType = 0xFF
)

// String 返回帧类型的可读名称。
func (t FrameType) String() string {
	switch t {
	case TypeHeartbeat:
		return "HEARTBEAT"
	case TypeRegister:
		return "REGISTER"
	case TypeTaskPush:
		return "TASK_PUSH"
	case TypeFileReq:
		return "FILE_REQ"
	case TypeFileResp:
		return "FILE_RESP"
	case TypeDataSmall:
		return "DATA_SMALL"
	case TypeCertRenew:
		return "CERT_RENEW"
	case TypeDataSmallResp:
		return "DATA_SMALL_RESP"
	case TypeRegisterResp:
		return "REGISTER_RESP"
	case TypeCertRenewResp:
		return "CERT_RENEW_RESP"
	case TypeDataReqNew:
		return "DATA_REQ_NEW"
	case TypeDataReqNewResp:
		return "DATA_REQ_NEW_RESP"
	case TypeDataRequireFrag:
		return "DATA_REQUIRE_FRAG"
	case TypeDataUploadFrag:
		return "DATA_UPLOAD_FRAG"
	case TypeDataUploadFragResp:
		return "DATA_UPLOAD_FRAG_RESP"
	case TypeDataFinish:
		return "DATA_FINISH"
	case TypeDataRestart:
		return "DATA_RESTART"
	case TypeDataError:
		return "DATA_ERROR"
	case TypeCmdUpgrade:
		return "CMD_UPGRADE"
	case TypeCmdConfigPush:
		return "CMD_CONFIG_PUSH"
	case TypeCmdConfigFetch:
		return "CMD_CONFIG_FETCH"
	case TypeCmdRestart:
		return "CMD_RESTART"
	case TypeCmdAck:
		return "CMD_ACK"
	case TypeArtifactGetMeta:
		return "ARTIFACT_GET_META"
	case TypeArtifactGetMetaResp:
		return "ARTIFACT_GET_META_RESP"
	case TypeArtifactChunkReq:
		return "ARTIFACT_CHUNK_REQ"
	case TypeArtifactChunkResp:
		return "ARTIFACT_CHUNK_RESP"
	case TypeArtifactPutMeta:
		return "ARTIFACT_PUT_META"
	case TypeArtifactPutMetaResp:
		return "ARTIFACT_PUT_META_RESP"
	case TypeArtifactChunkPut:
		return "ARTIFACT_CHUNK_PUT"
	case TypeArtifactChunkPutResp:
		return "ARTIFACT_CHUNK_PUT_RESP"
	case TypeArtifactPutFinish:
		return "ARTIFACT_PUT_FINISH"
	case TypeArtifactPutFinishResp:
		return "ARTIFACT_PUT_FINISH_RESP"
	case TypeArtifactError:
		return "ARTIFACT_ERROR"
	case TypeError:
		return "ERROR"
	default:
		return "UNKNOWN"
	}
}

// IsValid 判断帧类型是否为协议已知类型。
func (t FrameType) IsValid() bool {
	switch t {
	case TypeHeartbeat, TypeRegister, TypeTaskPush, TypeFileReq, TypeFileResp,
		TypeDataSmall, TypeCertRenew, TypeDataSmallResp, TypeRegisterResp, TypeCertRenewResp,
		TypeDataReqNew, TypeDataReqNewResp, TypeDataRequireFrag, TypeDataUploadFrag,
		TypeDataUploadFragResp, TypeDataFinish, TypeDataRestart, TypeDataError,
		TypeCmdUpgrade, TypeCmdConfigPush, TypeCmdConfigFetch, TypeCmdRestart, TypeCmdAck,
		TypeArtifactGetMeta, TypeArtifactGetMetaResp, TypeArtifactChunkReq, TypeArtifactChunkResp,
		TypeArtifactPutMeta, TypeArtifactPutMetaResp, TypeArtifactChunkPut, TypeArtifactChunkPutResp,
		TypeArtifactPutFinish, TypeArtifactPutFinishResp, TypeArtifactError,
		TypeError:
		return true
	default:
		return false
	}
}

// MaxPayloadSize 返回该帧类型允许的最大 payload 长度。
func (t FrameType) MaxPayloadSize() uint32 {
	switch t {
	case TypeHeartbeat, TypeRegister, TypeDataSmall, TypeCertRenew,
		TypeDataSmallResp, TypeRegisterResp, TypeCertRenewResp,
		TypeCmdAck, TypeError:
		return ControlFrameMaxPayloadSize
	default:
		return MaxFrameSize - uint32(HeaderSize)
	}
}

// IsCommandFrame 判断是否属于管理命令段（0x20-0x2F）。
func (t FrameType) IsCommandFrame() bool {
	return t >= 0x20 && t <= 0x2F
}

// IsDownlinkCommand 判断是否属于网关下行命令（0x20-0x2E）。
func (t FrameType) IsDownlinkCommand() bool {
	return t >= 0x20 && t <= 0x2E
}

// IsLargeDataFrame 判断是否属于大数据拉取段（0x10-0x17）。
func (t FrameType) IsLargeDataFrame() bool {
	return t >= 0x10 && t <= 0x17
}

// IsLargeDataUplink 判断是否属于大数据上行帧（0x10、0x13）。
// 0x17 DATA_ERROR 是双向帧，本方法不把它判为上行。
func (t FrameType) IsLargeDataUplink() bool {
	return t == TypeDataReqNew || t == TypeDataUploadFrag
}

// IsLargeDataDownlink 判断是否属于大数据下行帧（0x11、0x12、0x14、0x15、0x16）。
// 0x17 DATA_ERROR 是双向帧，本方法不把它判为下行。
func (t FrameType) IsLargeDataDownlink() bool {
	switch t {
	case TypeDataReqNewResp, TypeDataRequireFrag, TypeDataUploadFragResp,
		TypeDataFinish, TypeDataRestart:
		return true
	default:
		return false
	}
}

// IsArtifactFrame 判断是否属于物料代理段（0x30-0x39 与 0x3F）。
func (t FrameType) IsArtifactFrame() bool {
	switch t {
	case TypeArtifactGetMeta, TypeArtifactGetMetaResp,
		TypeArtifactChunkReq, TypeArtifactChunkResp,
		TypeArtifactPutMeta, TypeArtifactPutMetaResp,
		TypeArtifactChunkPut, TypeArtifactChunkPutResp,
		TypeArtifactPutFinish, TypeArtifactPutFinishResp,
		TypeArtifactError:
		return true
	default:
		return false
	}
}

// IsArtifactUplink 判断是否属于物料上行帧（0x30、0x32、0x34、0x36、0x38）。
// 0x3F ARTIFACT_ERROR 是双向帧，本方法不把它判为上行。
func (t FrameType) IsArtifactUplink() bool {
	switch t {
	case TypeArtifactGetMeta, TypeArtifactChunkReq,
		TypeArtifactPutMeta, TypeArtifactChunkPut, TypeArtifactPutFinish:
		return true
	default:
		return false
	}
}

// IsArtifactDownlink 判断是否属于物料下行帧（0x31、0x33、0x35、0x37、0x39）。
// 0x3F ARTIFACT_ERROR 是双向帧，本方法不把它判为下行。
func (t FrameType) IsArtifactDownlink() bool {
	switch t {
	case TypeArtifactGetMetaResp, TypeArtifactChunkResp,
		TypeArtifactPutMetaResp, TypeArtifactChunkPutResp, TypeArtifactPutFinishResp:
		return true
	default:
		return false
	}
}
