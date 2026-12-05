// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package command

import (
	"os"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	commandpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/command"
)

// MaxInlineConfigBytes 是 inline 模式下允许的最大 config_bytes 长度
// （design.md §Decision 6）。与 proto 注释中"<=16KB"对齐，做硬性 reject。
const MaxInlineConfigBytes = 16 * 1024

// ConfigReloadFunc 是 main.go 注入的"加载并应用新配置"回调。当前实现仅
// 把磁盘上的新文件用 config.Load 验证一遍，**并不替换 agent 进程内的
// 活跃配置**——hot-reload 不在本 change 范围（详见 proposal.md §Risks）。
// 返回 nil 即视为新配置可以被未来一次重启采纳。
type ConfigReloadFunc func(configBytes []byte) error

// ConfigPushHandler 处理 CMD_CONFIG_PUSH (0x21)。仅支持 INLINE 模式；
// REFERENCE 模式按 design.md §Decision 6 作为显式 stub 拒绝。
type ConfigPushHandler struct {
	fw         FrameWriter
	configPath string
	reload     ConfigReloadFunc
	log        *zap.Logger
}

// NewConfigPushHandler 构造一个 ConfigPushHandler。
func NewConfigPushHandler(fw FrameWriter, configPath string, reload ConfigReloadFunc, log *zap.Logger) *ConfigPushHandler {
	return &ConfigPushHandler{fw: fw, configPath: configPath, reload: reload, log: log}
}

// Handle 实现 connector.FrameHandler。失败码语义：
//   - BadPayload：unmarshal 失败；
//   - InvalidArg：UNSPECIFIED 模式 / inline 超长 / reload 返回 error；
//   - NotSupported：REFERENCE 模式（本 change 显式不实现）。
func (h *ConfigPushHandler) Handle(frame *protocol.Frame) {
	p := &commandpb.CmdConfigPushPayload{}
	if err := proto.Unmarshal(frame.Payload, p); err != nil {
		h.log.Warn("CMD_CONFIG_PUSH: bad payload", zap.Error(err))
		_ = WriteAck(h.fw, "", commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeBadPayload, "bad payload: "+err.Error(), nil)
		return
	}

	switch p.Mode {
	case commandpb.ConfigMode_CONFIG_MODE_INLINE:
		h.handleInline(p)
	case commandpb.ConfigMode_CONFIG_MODE_REFERENCE:
		h.log.Info("CMD_CONFIG_PUSH: reference mode not implemented",
			zap.String("task_id", p.TaskId), zap.String("md5", p.ConfigMd5))
		_ = WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeNotSupported, "config reference mode not yet implemented", nil)
	default:
		// CONFIG_MODE_UNSPECIFIED 或未来出现的未知模式。
		h.log.Warn("CMD_CONFIG_PUSH: unspecified mode",
			zap.String("task_id", p.TaskId), zap.Int32("mode", int32(p.Mode)))
		_ = WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeInvalidArg, "config mode unspecified", nil)
	}
}

// handleInline 实现 INLINE 模式的"size check → atomic write → reload 校验 → ack"流程。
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

	// atomic-write：先写到 <path>.tmp，再 rename，避免崩溃半写。
	tmp := h.configPath + ".tmp"
	if err := os.WriteFile(tmp, p.ConfigBytes, 0o600); err != nil {
		h.log.Warn("CMD_CONFIG_PUSH: write tmp failed", zap.String("path", tmp), zap.Error(err))
		_ = WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeIO, "write tmp: "+err.Error(), nil)
		return
	}
	if err := os.Rename(tmp, h.configPath); err != nil {
		h.log.Warn("CMD_CONFIG_PUSH: rename failed", zap.String("path", h.configPath), zap.Error(err))
		_ = os.Remove(tmp) // best-effort 清理
		_ = WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeIO, "rename: "+err.Error(), nil)
		return
	}

	// reload 在本 change 中只做"语法/字段校验"，不替换运行时状态。
	if h.reload != nil {
		if err := h.reload(p.ConfigBytes); err != nil {
			h.log.Warn("CMD_CONFIG_PUSH: reload validation failed",
				zap.String("task_id", p.TaskId), zap.Error(err))
			_ = WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_FAILED,
				ErrCodeInvalidArg, "reload: "+err.Error(), nil)
			return
		}
	}

	h.log.Info("CMD_CONFIG_PUSH success",
		zap.String("task_id", p.TaskId), zap.Int("bytes", len(p.ConfigBytes)))
	_ = WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_SUCCESS, 0, "", nil)
}
