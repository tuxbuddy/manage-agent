// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package command

import (
	"testing"

	"github.com/oekit/logx"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	commandpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/command"
)

func TestUpgradeHandler_WellFormed(t *testing.T) {
	fw := &fakeFW{}
	h := NewUpgradeHandler(fw, logx.Nop())

	body, _ := proto.Marshal(&commandpb.CmdUpgradePayload{
		TaskId:        "tk-200",
		ArtifactId:    "art-1",
		TargetVersion: "v0.2.0",
		DownloadUrl:   "http://file/abc",
		Md5:           "deadbeef",
	})
	h.Handle(&protocol.Frame{Type: protocol.TypeCmdUpgrade, Payload: body})

	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_FAILED {
		t.Fatalf("status: got=%v want=FAILED (stub)", ack.Status)
	}
	if ack.ErrorCode != ErrCodeNotSupported {
		t.Fatalf("error_code: got=%d want=%d", ack.ErrorCode, ErrCodeNotSupported)
	}
	if ack.TaskId != "tk-200" {
		t.Fatalf("task_id: got=%q", ack.TaskId)
	}
}

func TestUpgradeHandler_BadPayload(t *testing.T) {
	fw := &fakeFW{}
	h := NewUpgradeHandler(fw, logx.Nop())

	h.Handle(&protocol.Frame{Type: protocol.TypeCmdUpgrade, Payload: []byte{0xff, 0xff}})
	ack := ackOf(t, fw)
	if ack.Status != commandpb.AckStatus_ACK_STATUS_FAILED || ack.ErrorCode != ErrCodeBadPayload {
		t.Fatalf("got status=%v code=%d, want FAILED+BadPayload", ack.Status, ack.ErrorCode)
	}
}
