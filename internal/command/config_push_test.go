// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package command

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	commandpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/command"
)

func TestConfigPushHandler_InlineHappyPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}

	fw := &fakeFW{}
	reloadCalls := 0
	var reloadGot []byte
	reload := func(b []byte) error { reloadCalls++; reloadGot = b; return nil }
	h := NewConfigPushHandler(fw, path, reload, zap.NewNop())

	newCfg := []byte("log:\n  level: debug\n")
	body, _ := proto.Marshal(&commandpb.CmdConfigPushPayload{
		TaskId:      "tk-100",
		Mode:        commandpb.ConfigMode_CONFIG_MODE_INLINE,
		ConfigBytes: newCfg,
	})
	h.Handle(&protocol.Frame{Type: protocol.TypeCmdConfigPush, Payload: body})

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_SUCCESS {
		t.Fatalf("status: got=%v err=%q", ack.Status, ack.ErrorMessage)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(newCfg) {
		t.Fatalf("config file not updated: got=%q err=%v", got, err)
	}
	if reloadCalls != 1 {
		t.Fatalf("reload calls: got=%d want=1", reloadCalls)
	}
	if string(reloadGot) != string(newCfg) {
		t.Fatalf("reload got bytes mismatch")
	}
}

func TestConfigPushHandler_InlineOversized(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	fw := &fakeFW{}
	h := NewConfigPushHandler(fw, path, nil, zap.NewNop())

	big := make([]byte, MaxInlineConfigBytes+1)
	body, _ := proto.Marshal(&commandpb.CmdConfigPushPayload{
		TaskId:      "tk-101",
		Mode:        commandpb.ConfigMode_CONFIG_MODE_INLINE,
		ConfigBytes: big,
	})
	h.Handle(&protocol.Frame{Type: protocol.TypeCmdConfigPush, Payload: body})

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_FAILED || ack.ErrorCode != ErrCodeInvalidArg {
		t.Fatalf("got status=%v code=%d, want FAILED+InvalidArg", ack.Status, ack.ErrorCode)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("oversized push must NOT touch config file, stat err=%v", err)
	}
}

func TestConfigPushHandler_InlineReloadError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	fw := &fakeFW{}
	reload := func(_ []byte) error { return errors.New("syntax error: bad yaml") }
	h := NewConfigPushHandler(fw, path, reload, zap.NewNop())

	body, _ := proto.Marshal(&commandpb.CmdConfigPushPayload{
		TaskId:      "tk-102",
		Mode:        commandpb.ConfigMode_CONFIG_MODE_INLINE,
		ConfigBytes: []byte("ok"),
	})
	h.Handle(&protocol.Frame{Type: protocol.TypeCmdConfigPush, Payload: body})

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_FAILED || ack.ErrorCode != ErrCodeInvalidArg {
		t.Fatalf("got status=%v code=%d, want FAILED+InvalidArg", ack.Status, ack.ErrorCode)
	}
}

func TestConfigPushHandler_ReferenceModeNotSupported(t *testing.T) {
	fw := &fakeFW{}
	h := NewConfigPushHandler(fw, "/tmp/x", nil, zap.NewNop())

	body, _ := proto.Marshal(&commandpb.CmdConfigPushPayload{
		TaskId:    "tk-103",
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
	h := NewConfigPushHandler(fw, "/tmp/x", nil, zap.NewNop())

	body, _ := proto.Marshal(&commandpb.CmdConfigPushPayload{
		TaskId: "tk-104",
		Mode:   commandpb.ConfigMode_CONFIG_MODE_UNSPECIFIED,
	})
	h.Handle(&protocol.Frame{Type: protocol.TypeCmdConfigPush, Payload: body})

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_FAILED || ack.ErrorCode != ErrCodeInvalidArg {
		t.Fatalf("got status=%v code=%d, want FAILED+InvalidArg", ack.Status, ack.ErrorCode)
	}
}
