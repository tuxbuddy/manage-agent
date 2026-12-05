// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package task

import (
	"fmt"
	"os/exec"

	"go.uber.org/zap"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	commonpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/common"
	"github.com/yi-nology/manage-agent/internal/connector"
)

// Runner 执行从 Gateway 接收到的任务。
//
// 注意：在变更 refactor-task-manager-v3 之后，proto 中已删除旧版的
// TASK_PUSH 载荷格式（CreateTaskRequest）。Agent 端将在变更
// refactor-agent-v3 中重写；在此期间，本桩实现仅记录入站帧并返回，
// 以便二进制仍可构建/测试。
type Runner struct {
	conn    *connector.Connector
	dataDir string
	log     *zap.Logger
}

// NewRunner 创建一个新的任务执行器。
func NewRunner(conn *connector.Connector, dataDir string, log *zap.Logger) *Runner {
	return &Runner{conn: conn, dataDir: dataDir, log: log}
}

// HandleTaskPush 处理一个 TASK_PUSH 帧。
//
// v3 迁移说明：载荷格式将切换为针对 OpsTaskAction 的具体帧
// （CMD_UPGRADE / CMD_CONFIG_PUSH / CMD_CONFIG_FETCH / CMD_RESTART）。
// 在 refactor-agent-v3 落地之前，这里只做记录处理。
func (r *Runner) HandleTaskPush(frame *protocol.Frame) {
	r.log.Warn("legacy TASK_PUSH received; agent task pipeline is being migrated",
		zap.Uint32("payload_bytes", uint32(len(frame.Payload))),
		zap.String("frame_type", frame.Type.String()))
}

func (r *Runner) downloadFile(action *commonpb.TaskAction) error {
	// 通过 Gateway/FileSvc 请求文件分块。
	r.log.Info("downloading file", zap.String("file", action.FileName), zap.String("md5", action.FileMd5))
	// TODO: 通过 FILE_REQ/FILE_RESP 帧实现按分块下载。
	return nil
}

func (r *Runner) executeCommand(action *commonpb.TaskAction) error {
	r.log.Info("executing command", zap.String("cmd", action.Command))
	cmd := exec.Command("sh", "-c", action.Command)
	cmd.Dir = r.dataDir
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("execute: %w, output: %s", err, string(output))
	}
	r.log.Debug("command output", zap.String("output", string(output)))
	return nil
}
