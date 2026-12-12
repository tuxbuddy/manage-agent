package command

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/oekit/logx"
	"google.golang.org/protobuf/proto"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/protocol"
	commandpb "github.com/tuxbuddy/manage-agent/plugins/protocol/command"
)

// pushInline 构造一条 inline 模式的 CMD_CONFIG_PUSH 帧。
func pushInline(t *testing.T, taskID string, payload []byte) *protocol.Frame {
	t.Helper()
	body, err := proto.Marshal(&commandpb.CmdConfigPushPayload{
		TaskId:      taskID,
		Mode:        commandpb.ConfigMode_CONFIG_MODE_INLINE,
		ConfigBytes: payload,
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return &protocol.Frame{Type: protocol.TypeCmdConfigPush, Payload: body}
}

// TestConfigPushHandler_InlineApplied 覆盖「已热生效」的回执形态。
func TestConfigPushHandler_InlineApplied(t *testing.T) {
	fw := &fakeFW{}
	var got []byte
	apply := func(b []byte) config.ApplyResult {
		got = b
		return config.ApplyResult{
			Status:        config.ApplyStatusApplied,
			Version:       "v-1234",
			AppliedFields: []string{"log.level"},
		}
	}
	h := NewConfigPushHandler(fw, apply, logx.Nop())

	newCfg := []byte("log:\n  level: debug\n")
	h.Handle(pushInline(t, "tk-100", newCfg))

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_SUCCESS {
		t.Fatalf("status: got=%v err=%q", ack.Status, ack.ErrorMessage)
	}
	if ack.ApplyStatus != commandpb.ConfigApplyStatus_CONFIG_APPLY_STATUS_APPLIED {
		t.Fatalf("apply_status: got=%v want APPLIED", ack.ApplyStatus)
	}
	if string(got) != string(newCfg) {
		t.Fatalf("apply got bytes mismatch")
	}
	var res config.ApplyResult
	if err := json.Unmarshal(ack.Result, &res); err != nil {
		t.Fatalf("result not json: %v", err)
	}
	if res.Status != config.ApplyStatusApplied || res.Version != "v-1234" {
		t.Fatalf("result = %+v", res)
	}
}

// TestConfigPushHandler_InlinePendingRestart 覆盖「待重启」的回执形态：
// ack 仍是成功，但 apply_status 与明细都写明哪些字段要重启才生效。
func TestConfigPushHandler_InlinePendingRestart(t *testing.T) {
	fw := &fakeFW{}
	apply := func(b []byte) config.ApplyResult {
		return config.ApplyResult{
			Status:               config.ApplyStatusPendingRestart,
			Version:              "v-5678",
			AppliedFields:        []string{"log.level"},
			PendingRestartFields: []string{"gateway_addrs"},
		}
	}
	h := NewConfigPushHandler(fw, apply, logx.Nop())

	h.Handle(pushInline(t, "tk-101", []byte("log:\n  level: debug\n")))

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_SUCCESS {
		t.Fatalf("status: got=%v err=%q", ack.Status, ack.ErrorMessage)
	}
	if ack.ApplyStatus != commandpb.ConfigApplyStatus_CONFIG_APPLY_STATUS_PENDING_RESTART {
		t.Fatalf("apply_status: got=%v want PENDING_RESTART", ack.ApplyStatus)
	}
	var res config.ApplyResult
	if err := json.Unmarshal(ack.Result, &res); err != nil {
		t.Fatalf("result not json: %v", err)
	}
	if len(res.PendingRestartFields) != 1 || res.PendingRestartFields[0] != "gateway_addrs" {
		t.Fatalf("pending_restart_fields = %v", res.PendingRestartFields)
	}
}

// TestConfigPushHandler_InlineRejected 覆盖「被拒绝」的回执形态。
func TestConfigPushHandler_InlineRejected(t *testing.T) {
	fw := &fakeFW{}
	apply := func(b []byte) config.ApplyResult {
		return config.ApplyResult{
			Status:     config.ApplyStatusRejected,
			Reason:     "parse config: yaml: line 1: did not find expected node",
			RejectKind: config.RejectKindParse,
		}
	}
	h := NewConfigPushHandler(fw, apply, logx.Nop())

	h.Handle(pushInline(t, "tk-102", []byte("broken: [")))

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_FAILED || ack.ErrorCode != ErrCodeInvalidArg {
		t.Fatalf("got status=%v code=%d, want FAILED+InvalidArg", ack.Status, ack.ErrorCode)
	}
	if ack.ApplyStatus != commandpb.ConfigApplyStatus_CONFIG_APPLY_STATUS_REJECTED {
		t.Fatalf("apply_status: got=%v want REJECTED", ack.ApplyStatus)
	}
	if ack.ErrorMessage == "" {
		t.Fatal("rejected ack must carry a reason")
	}
}

// TestConfigPushHandler_InlineRejectedPersist 覆盖落盘失败映射到 IO 错误码。
func TestConfigPushHandler_InlineRejectedPersist(t *testing.T) {
	fw := &fakeFW{}
	apply := func(b []byte) config.ApplyResult {
		return config.ApplyResult{
			Status:     config.ApplyStatusRejected,
			Reason:     "persist: rename: is a directory",
			RejectKind: config.RejectKindPersist,
		}
	}
	h := NewConfigPushHandler(fw, apply, logx.Nop())

	h.Handle(pushInline(t, "tk-103", []byte("log:\n  level: debug\n")))

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_FAILED || ack.ErrorCode != ErrCodeIO {
		t.Fatalf("got status=%v code=%d, want FAILED+IO", ack.Status, ack.ErrorCode)
	}
	if ack.ApplyStatus != commandpb.ConfigApplyStatus_CONFIG_APPLY_STATUS_REJECTED {
		t.Fatalf("apply_status: got=%v want REJECTED", ack.ApplyStatus)
	}
}

// TestConfigPushHandler_ApplyNotWired 覆盖「apply 没接线」：显式拒绝，不写盘。
func TestConfigPushHandler_ApplyNotWired(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	fw := &fakeFW{}
	h := NewConfigPushHandler(fw, nil, logx.Nop())

	h.Handle(pushInline(t, "tk-104", []byte("log:\n  level: debug\n")))

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_FAILED || ack.ErrorCode != ErrCodeNotSupported {
		t.Fatalf("got status=%v code=%d, want FAILED+NotSupported", ack.Status, ack.ErrorCode)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("config file must not be touched, stat err=%v", err)
	}
}

func TestConfigPushHandler_InlineOversized(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	fw := &fakeFW{}
	h := NewConfigPushHandler(fw, nil, logx.Nop())

	big := make([]byte, MaxInlineConfigBytes+1)
	h.Handle(pushInline(t, "tk-105", big))

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_FAILED || ack.ErrorCode != ErrCodeInvalidArg {
		t.Fatalf("got status=%v code=%d, want FAILED+InvalidArg", ack.Status, ack.ErrorCode)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("oversized push must NOT touch config file, stat err=%v", err)
	}
}

func TestConfigPushHandler_ReferenceModeNotSupported(t *testing.T) {
	fw := &fakeFW{}
	h := NewConfigPushHandler(fw, nil, logx.Nop())

	body, _ := proto.Marshal(&commandpb.CmdConfigPushPayload{
		TaskId:    "tk-106",
		Mode:      commandpb.ConfigMode_CONFIG_MODE_REFERENCE,
		ConfigMd5: "abc",
	})
	h.Handle(&protocol.Frame{Type: protocol.TypeCmdConfigPush, Payload: body})

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_FAILED || ack.ErrorCode != ErrCodeNotSupported {
		t.Fatalf("got status=%v code=%d, want FAILED+NotSupported", ack.Status, ack.ErrorCode)
	}
}

func TestConfigPushHandler_UnspecifiedMode(t *testing.T) {
	fw := &fakeFW{}
	h := NewConfigPushHandler(fw, nil, logx.Nop())

	body, _ := proto.Marshal(&commandpb.CmdConfigPushPayload{
		TaskId: "tk-107",
		Mode:   commandpb.ConfigMode_CONFIG_MODE_UNSPECIFIED,
	})
	h.Handle(&protocol.Frame{Type: protocol.TypeCmdConfigPush, Payload: body})

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_FAILED || ack.ErrorCode != ErrCodeInvalidArg {
		t.Fatalf("got status=%v code=%d, want FAILED+InvalidArg", ack.Status, ack.ErrorCode)
	}
}
