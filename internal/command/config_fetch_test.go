// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package command

import (
	"os"
	"path/filepath"
	"testing"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	commandpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/command"
)

func ackOf(t *testing.T, fw *fakeFW) *commandpb.CmdAckPayload {
	t.Helper()
	last := fw.lastFrame()
	if last == nil {
		t.Fatal("no frame written")
	}
	ack := &commandpb.CmdAckPayload{}
	if err := proto.Unmarshal(last.Payload, ack); err != nil {
		t.Fatalf("unmarshal ack: %v", err)
	}
	return ack
}

func TestConfigFetchHandler_HappyPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	want := []byte("log:\n  level: info\n")
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	fw := &fakeFW{}
	h := NewConfigFetchHandler(fw, path, zap.NewNop())

	body, _ := proto.Marshal(&commandpb.CmdConfigFetchPayload{TaskId: "tk-002"})
	h.Handle(&protocol.Frame{Type: protocol.TypeCmdConfigFetch, Payload: body})

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_SUCCESS {
		t.Fatalf("status: got=%v err=%q", ack.Status, ack.ErrorMessage)
	}
	if ack.TaskId != "tk-002" {
		t.Fatalf("task_id: got=%q", ack.TaskId)
	}
	if string(ack.Result) != string(want) {
		t.Fatalf("result bytes mismatch:\n got=%q\nwant=%q", ack.Result, want)
	}
}

func TestConfigFetchHandler_FileMissing(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "does-not-exist.yaml")
	fw := &fakeFW{}
	h := NewConfigFetchHandler(fw, missing, zap.NewNop())

	body, _ := proto.Marshal(&commandpb.CmdConfigFetchPayload{TaskId: "tk-003"})
	h.Handle(&protocol.Frame{Type: protocol.TypeCmdConfigFetch, Payload: body})

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_FAILED {
		t.Fatalf("status: got=%v want=FAILED", ack.Status)
	}
	if ack.ErrorCode != ErrCodeIO {
		t.Fatalf("error_code: got=%d want=%d", ack.ErrorCode, ErrCodeIO)
	}
	if ack.TaskId != "tk-003" {
		t.Fatalf("task_id: got=%q", ack.TaskId)
	}
}

func TestConfigFetchHandler_BadPayload(t *testing.T) {
	fw := &fakeFW{}
	h := NewConfigFetchHandler(fw, "/dev/null", zap.NewNop())

	h.Handle(&protocol.Frame{Type: protocol.TypeCmdConfigFetch, Payload: []byte{0xff}})
	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_FAILED || ack.ErrorCode != ErrCodeBadPayload {
		t.Fatalf("got status=%v code=%d, want FAILED+BadPayload", ack.Status, ack.ErrorCode)
	}
}
