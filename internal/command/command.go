// Package command 实现 agent 侧 CMD_*（0x20-0x23）入站帧的处理器：
// upgrade / config-push / config-fetch / restart。每个处理器都遵循同一约定：
//
//  1. 收到帧后 unmarshal 对应的 Cmd*Payload；
//  2. 执行命令；
//  3. 通过 WriteAck 写一帧 TypeCmdAck（0x2F）作为最终结果，CmdAckPayload
//     的 task_id 必须与请求侧一致（task-manager 据此关联状态）。
//
// 处理器通过 Dispatcher.Register 安装，由 connector 的读循环单 goroutine
// 调度（参见 dispatcher.go 注释）。本包不持有 dispatcher，只暴露各 Handler
// 的 Handle 方法供 main.go 直接 Register。
package command

import (
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/tuxbuddy/manage-agent/internal/protocol"
	commandpb "github.com/tuxbuddy/manage-agent/plugins/protocol/command"
)

// FrameWriter 是 command 包向 gateway 写帧的最小接口。生产环境中由
// *connector.Connector 通过 SendFrame 满足；测试中可使用内存桩。
type FrameWriter interface {
	SendFrame(frame *protocol.Frame) error
}

// 标准 error_code，用于 CmdAckPayload.error_code 字段。新增码请追加在末尾。
const (
	// ErrCodeBadPayload 表示 frame.payload 无法 unmarshal 成对应的
	// Cmd*Payload（gateway 序列化错误或被中间件改写）。
	ErrCodeBadPayload int32 = 1
	// ErrCodeNotSupported 表示该 CMD 在当前 agent 版本上是显式 stub
	// （例如未启用的 upgrade、未实现的 reference 模式 config push）。
	ErrCodeNotSupported int32 = 2
	// ErrCodeInvalidArg 表示 payload 解析成功，但语义上不合法
	// （例如 config_bytes 超过 16 KiB 上限、CONFIG_MODE_UNSPECIFIED）。
	ErrCodeInvalidArg int32 = 3
	// ErrCodeIO 表示命令执行过程中发生 I/O 错误（读配置文件、写临时文件失败等）。
	ErrCodeIO int32 = 4
)

// WriteAck 构造并发送一帧 TypeCmdAck。任何 CMD 处理器在终结时都通过它
// 把结果回送给 gateway。
//
// 入参：
//   - taskID：必须与原 CMD 帧的 task_id 字段一致；为空时表示原 payload
//     连 unmarshal 都没成功（约定上 ack 仍要写出，gateway 据此把"消息已收到
//     但坏掉了"与"消息丢失"区分开）。
//   - status：ACK_STATUS_SUCCESS 或 ACK_STATUS_FAILED。
//   - errCode / errMsg：仅在 status == FAILED 时有意义。
//   - result：命令特定的返回字节流。当前仅 CONFIG_FETCH 用它带回当前配置。
func WriteAck(fw FrameWriter, taskID string, status commandpb.AckStatus, errCode int32, errMsg string, result []byte) error {
	return WriteAckWithApply(fw, taskID, status, errCode, errMsg,
		commandpb.ConfigApplyStatus_CONFIG_APPLY_STATUS_UNSPECIFIED, result)
}

// WriteAckWithApply 在 WriteAck 的基础上带上配置生效状态（manage-agent#27）。
//
// apply_status 只对 CMD_CONFIG_PUSH 有意义：控制面据此区分「已生效」、
// 「待重启」与「被拒绝」，不必去解析 result 里的 JSON。
func WriteAckWithApply(fw FrameWriter, taskID string, status commandpb.AckStatus, errCode int32, errMsg string,
	applyStatus commandpb.ConfigApplyStatus, result []byte) error {
	ack := &commandpb.CmdAckPayload{
		TaskId:       taskID,
		Status:       status,
		ErrorCode:    errCode,
		ErrorMessage: errMsg,
		Result:       result,
		ApplyStatus:  applyStatus,
	}
	body, err := proto.Marshal(ack)
	if err != nil {
		// proto.Marshal 几乎不会失败；万一失败，把错误冒上去让 caller 记日志。
		return fmt.Errorf("command: marshal CmdAckPayload: %w", err)
	}
	frame := &protocol.Frame{
		Type:    protocol.TypeCmdAck,
		Version: protocol.ProtocolVersion,
		// SeqID 在控制面 ack 中没有去重含义（相关性由 task_id 提供），
		// 留 0 即可；gateway 侧不会用它做查询。
		Payload: body,
	}
	return fw.SendFrame(frame)
}
