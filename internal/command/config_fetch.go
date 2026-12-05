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

// ConfigFetchHandler 处理 CMD_CONFIG_FETCH (0x22)。语义：把当前生效配置文件
// 的字节内容回送给 gateway（design.md §Decision 5：以磁盘文件为权威，
// 不读内存中可能被 hot-patch 但未持久化的状态）。
type ConfigFetchHandler struct {
	fw         FrameWriter
	configPath string
	log        *zap.Logger
}

// NewConfigFetchHandler 构造一个 ConfigFetchHandler。configPath 应指向 agent
// 启动时 -config flag 解析出的同一路径。
func NewConfigFetchHandler(fw FrameWriter, configPath string, log *zap.Logger) *ConfigFetchHandler {
	return &ConfigFetchHandler{fw: fw, configPath: configPath, log: log}
}

// Handle 实现 connector.FrameHandler。
//
//   - payload 解析失败 → FAILED+BadPayload；
//   - 读文件失败 → FAILED+IO（包括文件不存在 / 权限不足 / I/O 错误）；
//   - 成功 → SUCCESS，result = 文件原始字节。
func (h *ConfigFetchHandler) Handle(frame *protocol.Frame) {
	p := &commandpb.CmdConfigFetchPayload{}
	if err := proto.Unmarshal(frame.Payload, p); err != nil {
		h.log.Warn("CMD_CONFIG_FETCH: bad payload", zap.Error(err))
		_ = WriteAck(h.fw, "", commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeBadPayload, "bad payload: "+err.Error(), nil)
		return
	}

	bytes, err := os.ReadFile(h.configPath)
	if err != nil {
		h.log.Warn("CMD_CONFIG_FETCH: read config file failed",
			zap.String("path", h.configPath), zap.String("task_id", p.TaskId), zap.Error(err))
		_ = WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeIO, err.Error(), nil)
		return
	}

	h.log.Info("CMD_CONFIG_FETCH success",
		zap.String("task_id", p.TaskId),
		zap.Int("bytes", len(bytes)))
	if err := WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_SUCCESS, 0, "", bytes); err != nil {
		h.log.Warn("CMD_CONFIG_FETCH: write SUCCESS ack failed", zap.Error(err))
	}
}
