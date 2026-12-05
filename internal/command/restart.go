// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package command

import (
	"os"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	commandpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/command"
	"github.com/yi-nology/manage-agent/internal/agentlog"
)

// osExit 在生产中等价于 os.Exit；测试时可被覆盖以观察 RESTART 路径而不真退进程。
var osExit = os.Exit

// ackFlushDelay 是 RESTART 在 ack 写帧后让 gateway TCP 队列把字节真正发出去
// 所等待的时间（参见 design.md §Decision 4）。值取自经验：100ms 起步、保留余量。
const ackFlushDelay = 200 * time.Millisecond

// RestartHandler 处理 CMD_RESTART (0x23)。流程：写 SUCCESS ack → flush 日志
// → os.Exit(0)；外层 supervisor（systemd / docker restart=always）负责拉起。
type RestartHandler struct {
	fw  FrameWriter
	log *zap.Logger
}

// NewRestartHandler 构造一个 RestartHandler。
func NewRestartHandler(fw FrameWriter, log *zap.Logger) *RestartHandler {
	return &RestartHandler{fw: fw, log: log}
}

// Handle 实现 connector.FrameHandler。错误处理策略：
//   - payload 解析失败：写 FAILED+ErrCodeBadPayload，task_id 为空，**不退进程**；
//   - 解析成功：写 SUCCESS，sleep ackFlushDelay，sync 日志，os.Exit(0)。
func (h *RestartHandler) Handle(frame *protocol.Frame) {
	p := &commandpb.CmdRestartPayload{}
	if err := proto.Unmarshal(frame.Payload, p); err != nil {
		h.log.Warn("CMD_RESTART: bad payload", zap.Error(err))
		if ackErr := WriteAck(h.fw, "", commandpb.AckStatus_ACK_STATUS_FAILED,
			ErrCodeBadPayload, "bad payload: "+err.Error(), nil); ackErr != nil {
			h.log.Warn("CMD_RESTART: write ack (bad-payload) failed", zap.Error(ackErr))
		}
		return
	}

	h.log.Info("CMD_RESTART received",
		zap.String("task_id", p.TaskId),
		zap.String("reason", p.Reason))

	if err := WriteAck(h.fw, p.TaskId, commandpb.AckStatus_ACK_STATUS_SUCCESS, 0, "", nil); err != nil {
		// ack 写失败仍然继续退出 —— 进程退出后 gateway 端会通过连接断开
		// 自动把 task 推进到 TIMEOUT 状态；不退进程反倒留下不一致（已 ack
		// 但拒绝重启，下次 push 会被去重表挡掉）。
		h.log.Warn("CMD_RESTART: write SUCCESS ack failed; continuing with restart anyway",
			zap.Error(err))
	}

	// 给 ack 在 TCP 队列里 flush 出去的时间。改为异步执行 flush+exit，
	// 让 Handle 立即返回，dispatcher 读循环在进程退出前的 ~200ms 内仍能
	// 处理其他入站帧（如 gateway 因未收到 ack 而重发的命令）。
	go func() {
		time.Sleep(ackFlushDelay)
		agentlog.Sync()
		osExit(0)
	}()
}
