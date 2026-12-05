// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package taskrunner

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// flakyReporter 在前 n 次调用时返回 transientErr，之后返回 nil。
type flakyReporter struct {
	failFirst    int32
	calls        int32
	transientErr error
}

func (f *flakyReporter) ReportTaskStatus(ctx context.Context, taskID string,
	agentID uint64, rpt Report) error {
	n := atomic.AddInt32(&f.calls, 1)
	if n <= f.failFirst {
		return f.transientErr
	}
	return nil
}

// alwaysFail 始终 fail，用于触发 spool。
type alwaysFail struct{ calls int32 }

func (a *alwaysFail) ReportTaskStatus(context.Context, string, uint64, Report) error {
	atomic.AddInt32(&a.calls, 1)
	return errors.New("transport down")
}

// TestRetryingReporter_EventualSuccess 前 2 次失败、第 3 次成功 → nil。
func TestRetryingReporter_EventualSuccess(t *testing.T) {
	orig := retrySleepFunc
	retrySleepFunc = func(time.Duration) {}
	defer func() { retrySleepFunc = orig }()

	fr := &flakyReporter{failFirst: 2, transientErr: errors.New("transient")}
	rr := &RetryingReporter{
		Inner:  fr,
		Policy: BackoffPolicy{MaxAttempts: 5, InitialDelay: 1, NoJitter: true},
	}
	err := rr.ReportTaskStatus(context.Background(), "t", 1,
		Report{Status: StatusSuccess})
	if err != nil {
		t.Fatalf("expected eventual success, err=%v", err)
	}
	if got := atomic.LoadInt32(&fr.calls); got != 3 {
		t.Fatalf("calls=%d, want 3", got)
	}
}

// TestRetryingReporter_SpoolOnExhaustion 重试全失败且配了 spool →
// 落盘成功后返回 nil。
func TestRetryingReporter_SpoolOnExhaustion(t *testing.T) {
	orig := retrySleepFunc
	retrySleepFunc = func(time.Duration) {}
	defer func() { retrySleepFunc = orig }()

	af := &alwaysFail{}
	spool, err := NewReportSpool(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("spool: %v", err)
	}
	rr := &RetryingReporter{
		Inner:  af,
		Spool:  spool,
		Policy: BackoffPolicy{MaxAttempts: 3, InitialDelay: 1, NoJitter: true},
	}
	err = rr.ReportTaskStatus(context.Background(), "t-spool", 9,
		Report{Status: StatusFailed, ErrorCode: ErrExecNonzero})
	if err != nil {
		t.Fatalf("expected nil (spool absorbs failure), got %v", err)
	}
	// 应有 3 次重试 attempt。
	if got := atomic.LoadInt32(&af.calls); got != 3 {
		t.Fatalf("calls=%d, want 3", got)
	}
	// spool 目录里应有一个 .json。
	files, _ := spool.list()
	if len(files) != 1 {
		t.Fatalf("spool files = %v, want 1", files)
	}
}

// TestRetryingReporter_NoSpoolReturnsError 没配 spool 时重试耗尽 → error。
func TestRetryingReporter_NoSpoolReturnsError(t *testing.T) {
	orig := retrySleepFunc
	retrySleepFunc = func(time.Duration) {}
	defer func() { retrySleepFunc = orig }()

	rr := &RetryingReporter{
		Inner:  &alwaysFail{},
		Policy: BackoffPolicy{MaxAttempts: 2, InitialDelay: 1, NoJitter: true},
	}
	err := rr.ReportTaskStatus(context.Background(), "t", 1,
		Report{Status: StatusSuccess})
	if err == nil {
		t.Fatal("expected error when spool absent and delivery fails")
	}
}

// TestRetryingReporter_NilInnerErrors 防护：Inner 为 nil 不应 panic。
func TestRetryingReporter_NilInnerErrors(t *testing.T) {
	rr := &RetryingReporter{}
	err := rr.ReportTaskStatus(context.Background(), "t", 1, Report{})
	if err == nil {
		t.Fatal("expected error on nil Inner")
	}
}

// TestRetryingReporter_ReplayFromSpool 先 Persist，再通过 ReplayFromSpool
// 用一个健康的 Inner 重放出去。
func TestRetryingReporter_ReplayFromSpool(t *testing.T) {
	spool, _ := NewReportSpool(t.TempDir(), nil)
	// 模拟"上次运行失败落盘"。
	_, _ = spool.Persist("t-replay", 3, Report{Status: StatusSuccess, OutputPreview: "ok"})

	// 新 session：Inner 已可达。
	healthy := &flakyReporter{failFirst: 0} // 永远成功
	rr := &RetryingReporter{Inner: healthy, Spool: spool}
	ok, fail, err := rr.ReplayFromSpool(context.Background())
	if err != nil || fail != 0 || ok != 1 {
		t.Fatalf("replay: ok=%d fail=%d err=%v", ok, fail, err)
	}
	// 文件应被删除。
	files, _ := spool.list()
	if len(files) != 0 {
		t.Fatalf("spool should be empty after replay, got %v", files)
	}
}
