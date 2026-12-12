package command_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/oekit/logx"
	"google.golang.org/protobuf/proto"

	"github.com/tuxbuddy/manage-agent/internal/command"
	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/connector"
	"github.com/tuxbuddy/manage-agent/internal/protocol"
	commandpb "github.com/tuxbuddy/manage-agent/plugins/protocol/command"
)

// integFW 是与 _test.go 中 fakeFW 等价的内存桩；这里声明为黑盒包测，
// 因此独立定义以避免 export。
type integFW struct{ frames []*protocol.Frame }

func (f *integFW) SendFrame(frame *protocol.Frame) error {
	f.frames = append(f.frames, frame)
	return nil
}

// TestIntegration_DispatcherWithAllHandlers 把四个 CMD handler 都注册到一个真实
// Dispatcher 上，然后逐一投递对应帧，断言每条 ack 路径都跑通且 task_id 与 status
// 正确。这是 M2 唯一的集成层测试（参见 tasks.md §3.10）。
//
// 它不依赖 net.Pipe / 真实 Connector：Dispatcher.Dispatch 是公开方法，
// 可以直接喂帧；这正好对应实际运行时 ReadLoop 内部的同一 code path。
func TestIntegration_DispatcherWithAllHandlers(t *testing.T) {
	// 准备一份磁盘 config，给 CONFIG_FETCH 用。
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgBytes := []byte("log:\n  level: info\nheartbeat_interval_sec: 30\n")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	fw := &integFW{}
	disp := connector.NewDispatcher(logx.Nop())

	// 用 stub 替换 osExit，避免 RESTART 把测试进程退掉。
	exited := make(chan int, 1)
	old := command.SwapOsExitForTest(func(code int) { exited <- code })
	t.Cleanup(func() { command.SwapOsExitForTest(old) })

	disp.Register(protocol.TypeCmdRestart, command.NewRestartHandler(fw, logx.Nop()).Handle)
	disp.Register(protocol.TypeCmdConfigFetch, command.NewConfigFetchHandler(fw, cfgPath, logx.Nop()).Handle)
	// 配置下发走真实的应用器：校验 → 热生效 → 原子落盘，
	// 这样集成测试覆盖的是真实链路，而不是一个永远成功的桩。
	curCfg, err := config.Parse(cfgBytes)
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	applier := config.NewApplier(cfgPath, curCfg)
	applier.RegisterHot("log.level", func(newCfg, oldCfg *config.Config) error { return nil })
	disp.Register(protocol.TypeCmdConfigPush, command.NewConfigPushHandler(fw, applier.Apply, logx.Nop()).Handle)
	disp.Register(protocol.TypeCmdUpgrade, command.NewUpgradeHandler(fw, logx.Nop()).Handle)

	// --- CMD_CONFIG_FETCH ---
	body, _ := proto.Marshal(&commandpb.CmdConfigFetchPayload{TaskId: "tk-fetch"})
	disp.Dispatch(&protocol.Frame{Type: protocol.TypeCmdConfigFetch, Payload: body})
	must := func(idx int, taskID string, status commandpb.AckStatus) *commandpb.CmdAckPayload {
		t.Helper()
		if idx >= len(fw.frames) {
			t.Fatalf("expected at least %d frames, got %d", idx+1, len(fw.frames))
		}
		fr := fw.frames[idx]
		if fr.Type != protocol.TypeCmdAck {
			t.Fatalf("frame[%d].Type: got=%d want=%d", idx, fr.Type, protocol.TypeCmdAck)
		}
		ack := &commandpb.CmdAckPayload{}
		if err := proto.Unmarshal(fr.Payload, ack); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if ack.TaskId != taskID {
			t.Fatalf("frame[%d] task_id: got=%q want=%q", idx, ack.TaskId, taskID)
		}
		if ack.Status != status {
			t.Fatalf("frame[%d] status: got=%v want=%v err=%q", idx, ack.Status, status, ack.ErrorMessage)
		}
		return ack
	}
	if got := must(0, "tk-fetch", commandpb.AckStatus_ACK_STATUS_SUCCESS).Result; string(got) != string(cfgBytes) {
		t.Fatalf("CONFIG_FETCH result mismatch:\n got=%q\nwant=%q", got, cfgBytes)
	}

	// --- CMD_CONFIG_PUSH (inline) ---
	newCfg := []byte("log:\n  level: debug\n")
	body, _ = proto.Marshal(&commandpb.CmdConfigPushPayload{
		TaskId:      "tk-push",
		Mode:        commandpb.ConfigMode_CONFIG_MODE_INLINE,
		ConfigBytes: newCfg,
	})
	disp.Dispatch(&protocol.Frame{Type: protocol.TypeCmdConfigPush, Payload: body})
	must(1, "tk-push", commandpb.AckStatus_ACK_STATUS_SUCCESS)
	got, _ := os.ReadFile(cfgPath)
	if string(got) != string(newCfg) {
		t.Fatalf("CONFIG_PUSH did not persist new bytes")
	}

	// --- CMD_UPGRADE (stub) ---
	body, _ = proto.Marshal(&commandpb.CmdUpgradePayload{TaskId: "tk-upgrade"})
	disp.Dispatch(&protocol.Frame{Type: protocol.TypeCmdUpgrade, Payload: body})
	a := must(2, "tk-upgrade", commandpb.AckStatus_ACK_STATUS_FAILED)
	if a.ErrorCode != command.ErrCodeNotSupported {
		t.Fatalf("UPGRADE error_code: got=%d want=NotSupported(%d)", a.ErrorCode, command.ErrCodeNotSupported)
	}

	// --- CMD_RESTART ---
	body, _ = proto.Marshal(&commandpb.CmdRestartPayload{TaskId: "tk-restart", Reason: "test"})
	disp.Dispatch(&protocol.Frame{Type: protocol.TypeCmdRestart, Payload: body})
	must(3, "tk-restart", commandpb.AckStatus_ACK_STATUS_SUCCESS)
	// RESTART 的 flush+exit 在独立 goroutine 中执行（ackFlushDelay=200ms），
	// Handle 立即返回使 dispatcher 可继续处理其他帧；此处用带超时的阻塞等待
	// 验证 osExit 最终被调用。
	select {
	case code := <-exited:
		if code != 0 {
			t.Fatalf("RESTART exit code: got=%d want=0", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RESTART did not invoke osExit within timeout")
	}
}
