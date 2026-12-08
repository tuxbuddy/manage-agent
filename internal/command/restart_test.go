// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package command

import (
	"sync"
	"testing"
	"time"

	"github.com/oekit/logx"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	commandpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/command"
)

// captureExit 把包级 osExit 暂时替换为一个会向 channel 推 code 的 stub，
// 测试结束自动还原。
func captureExit(t *testing.T) <-chan int {
	t.Helper()
	ch := make(chan int, 1)
	old := osExit
	osExit = func(code int) {
		select {
		case ch <- code:
		default:
		}
	}
	t.Cleanup(func() { osExit = old })
	return ch
}

func TestRestartHandler_HappyPath(t *testing.T) {
	exitCh := captureExit(t)
	fw := &fakeFW{}
	h := NewRestartHandler(fw, logx.Nop())

	body, err := proto.Marshal(&commandpb.CmdRestartPayload{
		TaskId: "tk-001",
		Reason: "manual",
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	frame := &protocol.Frame{Type: protocol.TypeCmdRestart, Payload: body}

	// Handle 会 sleep 200ms + osExit；用 goroutine 隔离然后等 exit 信号。
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); h.Handle(frame) }()

	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf("exit code: got=%d want=0", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Handle did not call osExit within 2s")
	}
	wg.Wait()

	last := fw.lastFrame()
	if last == nil {
		t.Fatal("no ack frame written")
	}
	if last.Type != protocol.TypeCmdAck {
		t.Fatalf("ack type: got=%d want=%d", last.Type, protocol.TypeCmdAck)
	}
	ack := &commandpb.CmdAckPayload{}
	if err := proto.Unmarshal(last.Payload, ack); err != nil {
		t.Fatalf("unmarshal ack: %v", err)
	}
	if ack.Status != commandpb.AckStatus_ACK_STATUS_SUCCESS {
		t.Fatalf("ack status: got=%v want=SUCCESS", ack.Status)
	}
	if ack.TaskId != "tk-001" {
		t.Fatalf("ack task_id: got=%q want=%q", ack.TaskId, "tk-001")
	}
}

func TestRestartHandler_BadPayload(t *testing.T) {
	exitCh := captureExit(t)
	fw := &fakeFW{}
	h := NewRestartHandler(fw, logx.Nop())

	frame := &protocol.Frame{Type: protocol.TypeCmdRestart, Payload: []byte{0xff, 0xff}}
	h.Handle(frame) // bad payload 路径必须同步返回，不退进程

	select {
	case code := <-exitCh:
		t.Fatalf("Handle should NOT exit on bad payload, got code=%d", code)
	case <-time.After(50 * time.Millisecond):
		// expected: no exit
	}

	last := fw.lastFrame()
	ack := &commandpb.CmdAckPayload{}
	if err := proto.Unmarshal(last.Payload, ack); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if ack.Status != commandpb.AckStatus_ACK_STATUS_FAILED {
		t.Fatalf("status: got=%v want=FAILED", ack.Status)
	}
	if ack.ErrorCode != ErrCodeBadPayload {
		t.Fatalf("error_code: got=%d want=%d", ack.ErrorCode, ErrCodeBadPayload)
	}
	if ack.TaskId != "" {
		t.Fatalf("task_id should be empty when payload unmarshal fails, got=%q", ack.TaskId)
	}
}
