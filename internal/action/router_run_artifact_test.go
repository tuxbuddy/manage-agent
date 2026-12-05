// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package action

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	"github.com/yi-nology/manage-agent/internal/taskrunner"
)

// stubRunner 在测试里代替 taskrunner.Runner；记录最近一次 Execute 入参。
type stubRunner struct {
	mu         sync.Mutex
	lastTaskID string
	lastAction taskrunner.RunArtifactAction
	calls      atomic.Int32
}

func (s *stubRunner) Execute(_ context.Context, taskID string,
	act taskrunner.RunArtifactAction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastTaskID = taskID
	s.lastAction = act
	s.calls.Add(1)
	return nil
}

// runnerCaptureRep 在测试里代替 taskrunner.Reporter，记录 Report。
type runnerCaptureRep struct {
	mu      sync.Mutex
	reports []taskrunner.Report
}

func (r *runnerCaptureRep) ReportTaskStatus(_ context.Context, _ string,
	_ uint64, rpt taskrunner.Report) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reports = append(r.reports, rpt)
	return nil
}

// TestRouter_RunArtifact_Dispatch 验证 kind=run_artifact 的 envelope
// 被正确 JSON 反序列化并异步交给 runner。
func TestRouter_RunArtifact_Dispatch(t *testing.T) {
	runner := &stubRunner{}
	payload, _ := json.Marshal(taskrunner.RunArtifactAction{
		ArtifactMD5: "abc123",
		ArgsB64:     "LS1pbnN0YWxs", // "--install"
		TimeoutS:    30,
	})
	env := Envelope{
		Kind:    KindRunArtifact,
		TaskID:  "t-run",
		Payload: payload,
	}
	body, _ := json.Marshal(env)

	r := NewRouter(Options{Runner: runner, Log: zap.NewNop()})
	r.HandleTaskPush(&protocol.Frame{
		Type:    protocol.TypeTaskPush,
		SeqID:   1,
		Payload: body,
	})

	// 异步分派：轮询等待最多 2s。
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && runner.calls.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if runner.calls.Load() != 1 {
		t.Fatalf("runner.Execute calls = %d, want 1", runner.calls.Load())
	}
	if runner.lastTaskID != "t-run" {
		t.Fatalf("task_id = %q, want t-run", runner.lastTaskID)
	}
	if runner.lastAction.ArtifactMD5 != "abc123" {
		t.Fatalf("artifact_md5 = %q", runner.lastAction.ArtifactMD5)
	}
}

// TestRouter_RunArtifact_NoRunnerWired 验证 Runner 未装配时：
// 立即回落成一条 FAILED + E_DOWNLOAD 的 Report，给 task-manager 侧
// 一个显式信号而非静默丢弃。
func TestRouter_RunArtifact_NoRunnerWired(t *testing.T) {
	rep := &runnerCaptureRep{}
	payload, _ := json.Marshal(taskrunner.RunArtifactAction{ArtifactMD5: "x"})
	body, _ := json.Marshal(Envelope{
		Kind: KindRunArtifact, TaskID: "t-nowire", Payload: payload,
	})

	r := NewRouter(Options{RunnerReporter: rep, Log: zap.NewNop()})
	r.HandleTaskPush(&protocol.Frame{
		Type: protocol.TypeTaskPush, SeqID: 2, Payload: body,
	})

	if got := len(rep.reports); got != 1 {
		t.Fatalf("reports = %d, want 1", got)
	}
	if rep.reports[0].Status != taskrunner.StatusFailed {
		t.Fatalf("status = %q, want FAILED", rep.reports[0].Status)
	}
	if rep.reports[0].ErrorCode != taskrunner.ErrDownload {
		t.Fatalf("error_code = %q", rep.reports[0].ErrorCode)
	}
}

// TestRouter_RunArtifact_BadPayload 验证 payload 可解码为 JSON 但与
// RunArtifactAction 结构不兼容时回落到 FAILED + E_DOWNLOAD（router
// 已有 runner 但 envelope 的 payload 类型错了）。
func TestRouter_RunArtifact_BadPayload(t *testing.T) {
	rep := &runnerCaptureRep{}
	// payload 是合法 JSON（字符串字面量），能通过 decodeEnvelope，但
	// 再 unmarshal 到 RunArtifactAction 结构体时会失败。
	body, _ := json.Marshal(Envelope{
		Kind:    KindRunArtifact,
		TaskID:  "t-bad",
		Payload: json.RawMessage(`"not-an-object"`),
	})
	r := NewRouter(Options{
		Runner:         &stubRunner{},
		RunnerReporter: rep,
		Log:            zap.NewNop(),
	})
	r.HandleTaskPush(&protocol.Frame{
		Type: protocol.TypeTaskPush, SeqID: 3, Payload: body,
	})
	if got := len(rep.reports); got != 1 {
		t.Fatalf("reports = %d, want 1", got)
	}
	if rep.reports[0].ErrorCode != taskrunner.ErrDownload {
		t.Fatalf("error_code = %q, want %q",
			rep.reports[0].ErrorCode, taskrunner.ErrDownload)
	}
}
