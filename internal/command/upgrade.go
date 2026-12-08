// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package command

import (
	"github.com/oekit/logx"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	commandpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/command"
)

// UpgradeHandler 是 CMD_UPGRADE (0x20) 的显式 stub。本 change 范围内
// 仅打印请求并 ack FAILED+NotSupported（design.md §Risks R3）—— 真正的
// 升级链路（FileSvc 下载 → md5 校验 → 替换二进制 → 重启）将在下一个
// change 内实现，单元测试桩与 e2e 用 mock fileSvc 验。
type UpgradeHandler struct {
	fw  FrameWriter
	log logx.Logger
}

// NewUpgradeHandler 构造一个 UpgradeHandler。
func NewUpgradeHandler(fw FrameWriter, log logx.Logger) *UpgradeHandler {
	return &UpgradeHandler{fw: fw, log: log}
}

// Handle 实现 connector.FrameHandler。
func (h *UpgradeHandler) Handle(frame *protocol.Frame) {
	p := &commandpb.CmdUpgradePayload{}
	if err := proto.Unmarshal(frame.Payload, p); err != nil {
		h.log.Warn("CMD_UPGRADE: bad payload", logx.ErrKey, err)
		_ = WriteAck(h.fw, "", commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeBadPayload, "bad payload: "+err.Error(), nil)
		return
	}

	h.log.Info("CMD_UPGRADE received (stub: not implemented)",
		"task_id", p.TaskId,
		"artifact_id", p.ArtifactId,
		"target_version", p.TargetVersion,
		"download_url", p.DownloadUrl,
		"md5", p.Md5)
	_ = WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_FAILED,
		ErrCodeNotSupported, "upgrade chain not yet validated", nil)
}
