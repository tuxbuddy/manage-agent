// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package action

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	"github.com/yi-nology/manage-agent/internal/filepull"
	"github.com/yi-nology/manage-agent/internal/upgrade"
)

// ------------------------------------------------------------------
// 测试替身
// ------------------------------------------------------------------

type fakeUpgrader struct {
	calls atomic.Int32
	block chan struct{}
	err   error
}

func (f *fakeUpgrader) Execute(ctx context.Context, taskID string, act upgrade.UpgradeAction) error {
	f.calls.Add(1)
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return f.err
}

type capturingReporter struct {
	mu      sync.Mutex
	reports []upgrade.Report
}

func (r *capturingReporter) ReportTaskStatus(_ context.Context, _ string, _ uint64, rpt upgrade.Report) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reports = append(r.reports, rpt)
	return nil
}

func (r *capturingReporter) last() (upgrade.Report, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reports) == 0 {
		return upgrade.Report{}, false
	}
	return r.reports[len(r.reports)-1], true
}

// ------------------------------------------------------------------
// 文件拉取测试替身
// ------------------------------------------------------------------

type fakePuller struct {
	calls atomic.Int32
	block chan struct{}
	err   error

	mu      sync.Mutex
	actions []filepull.FilePullAction
}

func (f *fakePuller) Execute(ctx context.Context, _ string, act filepull.FilePullAction) error {
	f.calls.Add(1)
	f.mu.Lock()
	f.actions = append(f.actions, act)
	f.mu.Unlock()
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return f.err
}

func (f *fakePuller) lastAction() filepull.FilePullAction {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.actions) == 0 {
		return filepull.FilePullAction{}
	}
	return f.actions[len(f.actions)-1]
}

type captureFileReporter struct {
	mu      sync.Mutex
	reports []filepull.Report
}

func (r *captureFileReporter) ReportTaskStatus(_ context.Context, _ string, _ uint64, rpt filepull.Report) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reports = append(r.reports, rpt)
	return nil
}

func (r *captureFileReporter) last() (filepull.Report, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reports) == 0 {
		return filepull.Report{}, false
	}
	return r.reports[len(r.reports)-1], true
}

// buildFrame 帮助测试构造一个携带指定结构化信封的 TypeTaskPush 帧。
func buildFrame(t *testing.T, kind Kind, taskID string, payload interface{}) *protocol.Frame {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	env := Envelope{
		Kind:    kind,
		TaskID:  taskID,
		Payload: raw,
	}
	body, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return &protocol.Frame{
		Type:    protocol.TypeTaskPush,
		Version: protocol.ProtocolVersion,
		SeqID:   1,
		Payload: body,
	}
}

// ------------------------------------------------------------------
// 测试用例
// ------------------------------------------------------------------

func TestRouter_UpgradeDispatched(t *testing.T) {
	up := &fakeUpgrader{}
	rep := &capturingReporter{}

	r := NewRouter(Options{
		Upgrader: up,
		Reporter: rep,
		AgentID:  7,
		Log:      zap.NewNop(),
	})

	frame := buildFrame(t, KindUpgrade, "task-1", upgrade.UpgradeAction{
		MD5:           "abc123",
		TargetVersion: "v2",
	})
	r.HandleTaskPush(frame)

	// Execute 在 goroutine 中执行；这里短轮询等待。
	waitCalls(t, &up.calls, 1)

	// 正常分派路径下不应产生错误报告。
	rep.mu.Lock()
	defer rep.mu.Unlock()
	for _, rpt := range rep.reports {
		if rpt.Status == upgrade.StatusError {
			t.Fatalf("unexpected error report on happy dispatch: %+v", rpt)
		}
	}
}

// ctxCaptureUpgrader 阻塞直到 block 关闭或 ctx 取消，并记录退出时
// 看到的 ctx.Err()，用于验证 Router 把可取消的 Ctx 透传给了 Execute。
type ctxCaptureUpgrader struct {
	calls atomic.Int32
	block chan struct{}
	mu    sync.Mutex
	err   error
	done  chan struct{}
}

func (c *ctxCaptureUpgrader) Execute(ctx context.Context, _ string, _ upgrade.UpgradeAction) error {
	c.calls.Add(1)
	select {
	case <-c.block:
	case <-ctx.Done():
	}
	c.mu.Lock()
	c.err = ctx.Err()
	c.mu.Unlock()
	if c.done != nil {
		close(c.done)
	}
	return c.err
}

// TestRouter_CancellationPropagates 验证 Options.Ctx 被透传到后台分派
// goroutine：取消 Ctx 后，在途的 Execute 能感知到 ctx.Done()。
func TestRouter_CancellationPropagates(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	up := &ctxCaptureUpgrader{block: make(chan struct{}), done: make(chan struct{})}

	r := NewRouter(Options{
		Upgrader: up,
		Reporter: &capturingReporter{},
		AgentID:  7,
		Log:      zap.NewNop(),
		Ctx:      ctx,
	})

	r.HandleTaskPush(buildFrame(t, KindUpgrade, "task-x", upgrade.UpgradeAction{MD5: "m"}))
	waitCalls(t, &up.calls, 1)

	cancel()

	select {
	case <-up.done:
	case <-time.After(time.Second):
		t.Fatal("Execute did not return within 1s after Ctx cancel")
	}
	up.mu.Lock()
	got := up.err
	up.mu.Unlock()
	if got != context.Canceled {
		t.Fatalf("Execute ctx.Err() = %v, want context.Canceled", got)
	}
}

func TestRouter_ConcurrentUpgradeRejected(t *testing.T) {
	block := make(chan struct{})
	up := &fakeUpgrader{block: block}
	rep := &capturingReporter{}

	r := NewRouter(Options{
		Upgrader: up,
		Reporter: rep,
		AgentID:  7,
		Log:      zap.NewNop(),
	})

	f1 := buildFrame(t, KindUpgrade, "task-A", upgrade.UpgradeAction{MD5: "m"})
	f2 := buildFrame(t, KindUpgrade, "task-B", upgrade.UpgradeAction{MD5: "m"})

	r.HandleTaskPush(f1)
	// 给第一次分派一点时间抢占 in-flight 标志。
	time.Sleep(20 * time.Millisecond)
	r.HandleTaskPush(f2)

	// 第二次分派必须同步发出 "进行中" 错误报告。
	rep.mu.Lock()
	var foundInProgress bool
	for _, rpt := range rep.reports {
		if rpt.Reason == upgrade.ReasonInProgress {
			foundInProgress = true
		}
	}
	rep.mu.Unlock()
	if !foundInProgress {
		t.Fatalf("expected %q report, got %+v", upgrade.ReasonInProgress, rep.reports)
	}

	close(block)
	waitCalls(t, &up.calls, 1)
}

func TestRouter_UpgradePayloadDecodeError(t *testing.T) {
	up := &fakeUpgrader{}
	rep := &capturingReporter{}

	r := NewRouter(Options{Upgrader: up, Reporter: rep, Log: zap.NewNop()})

	// payload 是合法的 JSON（信封本身能正常序列化），但不是合法的
	// UpgradeAction——这里给的是一个数字而不是对象。
	env := Envelope{
		Kind:    KindUpgrade,
		TaskID:  "task-bad",
		Payload: json.RawMessage("42"),
	}
	body, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	r.HandleTaskPush(&protocol.Frame{
		Type:    protocol.TypeTaskPush,
		Payload: body,
	})

	if up.calls.Load() != 0 {
		t.Fatalf("upgrader should not have been called, calls=%d", up.calls.Load())
	}
	got, ok := rep.last()
	if !ok || got.Status != upgrade.StatusError || got.Reason != upgrade.ReasonInternal {
		t.Fatalf("unexpected report: %+v ok=%v", got, ok)
	}
}

func TestRouter_ExecCmdReportsNotImplemented(t *testing.T) {
	up := &fakeUpgrader{}
	rep := &capturingReporter{}
	r := NewRouter(Options{Upgrader: up, Reporter: rep, Log: zap.NewNop()})

	r.HandleTaskPush(buildFrame(t, KindExecCmd, "task-exec", map[string]string{"cmd": "ls"}))

	if up.calls.Load() != 0 {
		t.Fatalf("upgrader must not be called for exec_cmd")
	}
	got, ok := rep.last()
	if !ok || got.Status != upgrade.StatusError {
		t.Fatalf("expected error report for exec_cmd, got %+v", got)
	}
}

func TestRouter_FilePullDispatched(t *testing.T) {
	up := &fakeUpgrader{}
	rep := &capturingReporter{}
	fileRep := &captureFileReporter{}
	puller := &fakePuller{}

	r := NewRouter(Options{
		Upgrader:     up,
		Puller:       puller,
		Reporter:     rep,
		FileReporter: fileRep,
		Log:          zap.NewNop(),
	})

	r.HandleTaskPush(buildFrame(t, KindFilePull, "task-file",
		map[string]interface{}{"local_path": "/tmp/x"}))

	waitCalls(t, &puller.calls, 1)

	// 升级执行器一定不会被调用。
	if up.calls.Load() != 0 {
		t.Fatalf("upgrader unexpectedly called for file_pull")
	}
	// 捕获到的 action 必须与 payload 一致。
	if got := puller.lastAction(); got.LocalPath != "/tmp/x" {
		t.Fatalf("puller received %+v", got)
	}
	// 正常分派路径下不应产生错误报告。
	fileRep.mu.Lock()
	defer fileRep.mu.Unlock()
	if len(fileRep.reports) != 0 {
		t.Fatalf("no reports expected, got %+v", fileRep.reports)
	}
}

func TestRouter_FilePullConcurrent(t *testing.T) {
	// 两个并发的拉取请求都应被分派（与升级互斥不同）。
	release := make(chan struct{})
	puller := &fakePuller{block: release}
	fileRep := &captureFileReporter{}

	r := NewRouter(Options{
		Puller:       puller,
		FileReporter: fileRep,
		Log:          zap.NewNop(),
	})

	r.HandleTaskPush(buildFrame(t, KindFilePull, "task-A",
		map[string]interface{}{"local_path": "/a"}))
	r.HandleTaskPush(buildFrame(t, KindFilePull, "task-B",
		map[string]interface{}{"local_path": "/b"}))

	waitCalls(t, &puller.calls, 2)
	close(release)

	// 既无互斥也无错误，两次调用都不应产生错误报告。
	fileRep.mu.Lock()
	defer fileRep.mu.Unlock()
	if len(fileRep.reports) != 0 {
		t.Fatalf("no error reports expected, got %+v", fileRep.reports)
	}
}

func TestRouter_FilePullDecodeError(t *testing.T) {
	puller := &fakePuller{}
	fileRep := &captureFileReporter{}
	r := NewRouter(Options{
		Puller:       puller,
		FileReporter: fileRep,
		Log:          zap.NewNop(),
	})

	// 合法的 JSON 信封，但 payload 是个数字，不是 FilePullAction。
	env := Envelope{
		Kind:    KindFilePull,
		TaskID:  "task-bad",
		Payload: json.RawMessage("42"),
	}
	body, _ := json.Marshal(env)
	r.HandleTaskPush(&protocol.Frame{Type: protocol.TypeTaskPush, Payload: body})

	if puller.calls.Load() != 0 {
		t.Fatalf("puller must not be called on decode error")
	}
	got, ok := fileRep.last()
	if !ok || got.Status != filepull.StatusError || got.Reason != filepull.ReasonInternal {
		t.Fatalf("report=%+v ok=%v", got, ok)
	}
}

func TestRouter_FilePullNilPullerReportsError(t *testing.T) {
	fileRep := &captureFileReporter{}
	r := NewRouter(Options{FileReporter: fileRep, Log: zap.NewNop()})

	r.HandleTaskPush(buildFrame(t, KindFilePull, "task-no-puller",
		map[string]interface{}{"local_path": "/a"}))

	got, ok := fileRep.last()
	if !ok || got.Reason != filepull.ReasonInternal {
		t.Fatalf("expected internal_error, got %+v ok=%v", got, ok)
	}
}

func TestRouter_UnknownKindReportsError(t *testing.T) {
	up := &fakeUpgrader{}
	rep := &capturingReporter{}
	r := NewRouter(Options{Upgrader: up, Reporter: rep, Log: zap.NewNop()})

	r.HandleTaskPush(buildFrame(t, Kind("mystery"), "task-?", map[string]int{}))

	got, ok := rep.last()
	if !ok || got.Status != upgrade.StatusError {
		t.Fatalf("expected error report for unknown kind, got %+v", got)
	}
}

func TestRouter_NilUpgraderReportsError(t *testing.T) {
	rep := &capturingReporter{}
	r := NewRouter(Options{Reporter: rep, Log: zap.NewNop()})

	r.HandleTaskPush(buildFrame(t, KindUpgrade, "task-no-up", upgrade.UpgradeAction{MD5: "m"}))

	got, ok := rep.last()
	if !ok || got.Reason != upgrade.ReasonInternal {
		t.Fatalf("expected internal_error report, got %+v ok=%v", got, ok)
	}
}

func TestRouter_InvalidEnvelope_Silenced(t *testing.T) {
	rep := &capturingReporter{}
	up := &fakeUpgrader{}
	r := NewRouter(Options{Upgrader: up, Reporter: rep, Log: zap.NewNop()})

	// 完全损坏的 payload——根本不是 JSON。
	r.HandleTaskPush(&protocol.Frame{
		Type:    protocol.TypeTaskPush,
		Payload: []byte("\x00\xff"),
	})
	if up.calls.Load() != 0 {
		t.Fatalf("upgrader must not be called on malformed envelope")
	}
	// 因为没法解析出 task_id，所以也不发任何报告。
	rep.mu.Lock()
	defer rep.mu.Unlock()
	if len(rep.reports) != 0 {
		t.Fatalf("expected no reports on malformed envelope, got %d", len(rep.reports))
	}
}

func TestRouter_UpgraderErrorLogged(t *testing.T) {
	up := &fakeUpgrader{err: errors.New("boom")}
	rep := &capturingReporter{}
	r := NewRouter(Options{Upgrader: up, Reporter: rep, Log: zap.NewNop()})

	r.HandleTaskPush(buildFrame(t, KindUpgrade, "task-err", upgrade.UpgradeAction{MD5: "m"}))
	waitCalls(t, &up.calls, 1)
	// Router 不会重复报告；上报由 upgrader 自己负责。
	rep.mu.Lock()
	defer rep.mu.Unlock()
	if len(rep.reports) != 0 {
		t.Fatalf("router should not re-report upgrader errors, got %+v", rep.reports)
	}
}

// waitCalls 轮询调用计数器，最多等待 500ms。
func waitCalls(t *testing.T, c *atomic.Int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if c.Load() >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("call count %d never reached %d", c.Load(), want)
}
