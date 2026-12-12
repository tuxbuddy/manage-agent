package command

import (
	"encoding/json"

	"github.com/oekit/logx"
	"google.golang.org/protobuf/proto"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/protocol"
	commandpb "github.com/tuxbuddy/manage-agent/plugins/protocol/command"
)

// MaxInlineConfigBytes 是 inline 模式下允许的最大 config_bytes 长度
// （design.md §Decision 6）。与 proto 注释中"<=16KB"对齐，做硬性 reject。
const MaxInlineConfigBytes = 16 * 1024

// ConfigApplyFunc 是 main.go 注入的「应用新配置」回调。
//
// 返回结构化结果（manage-agent#27），让回执能区分「已生效」与「待重启」：
//   - config.ApplyStatusApplied：变更已全部热生效；
//   - config.ApplyStatusPendingRestart：部分变更需要重启才生效；
//   - config.ApplyStatusRejected：新配置被拒绝，运行态与磁盘都保持原样。
type ConfigApplyFunc func(configBytes []byte) config.ApplyResult

// ConfigPushHandler 处理 CMD_CONFIG_PUSH (0x21)。仅支持 INLINE 模式；
// REFERENCE 模式按 design.md §Decision 6 作为显式 stub 拒绝。
//
// 文件落盘由注入的 apply 回调负责（它同时负责热生效与版本推进）：
// 这样「被拒绝的配置」绝不会留在磁盘上，也不会被下次重启误采纳。
type ConfigPushHandler struct {
	fw    FrameWriter
	apply ConfigApplyFunc
	log   logx.Logger
}

// NewConfigPushHandler 构造一个 ConfigPushHandler。
func NewConfigPushHandler(fw FrameWriter, apply ConfigApplyFunc, log logx.Logger) *ConfigPushHandler {
	return &ConfigPushHandler{fw: fw, apply: apply, log: log}
}

// Handle 实现 connector.FrameHandler。失败码语义：
//   - BadPayload：unmarshal 失败；
//   - InvalidArg：UNSPECIFIED 模式 / inline 超长 / 配置被拒（校验类）；
//   - IO：配置被拒且原因是落盘失败；
//   - NotSupported：REFERENCE 模式（本 change 显式不实现）或 apply 未接线。
func (h *ConfigPushHandler) Handle(frame *protocol.Frame) {
	p := &commandpb.CmdConfigPushPayload{}
	if err := proto.Unmarshal(frame.Payload, p); err != nil {
		h.log.Warn("CMD_CONFIG_PUSH: bad payload", logx.ErrKey, err)
		_ = WriteAck(h.fw, "", commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeBadPayload, "bad payload: "+err.Error(), nil)
		return
	}

	switch p.Mode {
	case commandpb.ConfigMode_CONFIG_MODE_INLINE:
		h.handleInline(p)
	case commandpb.ConfigMode_CONFIG_MODE_REFERENCE:
		h.log.Info("CMD_CONFIG_PUSH: reference mode not implemented",
			"task_id", p.TaskId, "md5", p.ConfigMd5)
		_ = WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeNotSupported, "config reference mode not yet implemented", nil)
	default:
		// CONFIG_MODE_UNSPECIFIED 或未来出现的未知模式。
		h.log.Warn("CMD_CONFIG_PUSH: unspecified mode",
			"task_id", p.TaskId, "mode", int32(p.Mode))
		_ = WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeInvalidArg, "config mode unspecified", nil)
	}
}

// handleInline 实现 INLINE 模式的"size check → 应用（含热生效与落盘）→ ack"流程。
func (h *ConfigPushHandler) handleInline(p *commandpb.CmdConfigPushPayload) {
	if len(p.ConfigBytes) == 0 {
		_ = WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeInvalidArg, "inline config_bytes is empty", nil)
		return
	}
	if len(p.ConfigBytes) > MaxInlineConfigBytes {
		_ = WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeInvalidArg, "inline config_bytes exceeds 16KiB", nil)
		return
	}
	if h.apply == nil {
		// 没有接线 apply 就不能声称配置已生效：显式拒绝，不写盘。
		h.log.Warn("CMD_CONFIG_PUSH: config apply not wired")
		_ = WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeNotSupported, "config apply not wired", nil)
		return
	}

	res := h.apply(p.ConfigBytes)
	if err := h.writeApplyAck(p.TaskId, res); err != nil {
		h.log.Warn("CMD_CONFIG_PUSH: write ack failed", "task_id", p.TaskId, logx.ErrKey, err)
	}
}

// writeApplyAck 把应用结果写成回执。
//
// 回执同时给出两处信息：
//   - apply_status：稳定枚举（APPLIED / PENDING_RESTART / REJECTED），
//     控制面不解析 JSON 也能区分；
//   - result：JSON 明细（版本号、已热生效字段、待重启字段、拒绝原因）。
func (h *ConfigPushHandler) writeApplyAck(taskID string, res config.ApplyResult) error {
	payload, err := json.Marshal(res)
	if err != nil {
		// 明细序列化失败不应盖掉主结论：状态枚举仍然写出去。
		payload = nil
	}
	switch res.Status {
	case config.ApplyStatusRejected:
		code := ErrCodeInvalidArg
		if res.RejectKind == config.RejectKindPersist {
			code = ErrCodeIO
		}
		return WriteAckWithApply(h.fw, taskID, commandpb.AckStatus_ACK_STATUS_FAILED,
			code, res.Reason, commandpb.ConfigApplyStatus_CONFIG_APPLY_STATUS_REJECTED, payload)
	case config.ApplyStatusPendingRestart:
		return WriteAckWithApply(h.fw, taskID, commandpb.AckStatus_ACK_STATUS_SUCCESS, 0, "",
			commandpb.ConfigApplyStatus_CONFIG_APPLY_STATUS_PENDING_RESTART, payload)
	default:
		return WriteAckWithApply(h.fw, taskID, commandpb.AckStatus_ACK_STATUS_SUCCESS, 0, "",
			commandpb.ConfigApplyStatus_CONFIG_APPLY_STATUS_APPLIED, payload)
	}
}
