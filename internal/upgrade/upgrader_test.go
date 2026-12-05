// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package upgrade

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"
)

// ------------------------------------------------------------------
// 测试替身
// ------------------------------------------------------------------

type fakeArtifactClient struct {
	mu sync.Mutex

	// QueryByMD5 当前并未被 Upgrader 使用，但保留这个槽位用于面向
	// 未来的扩展与契约对齐。
	queryResult MetaResult
	queryErr    error

	// DownloadChunks 的行为。
	downloadErr     error
	downloadPayload []byte
	downloadCalls   atomic.Int32
}

func (f *fakeArtifactClient) QueryByMD5(_ context.Context, _ string) (MetaResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.queryResult, f.queryErr
}

func (f *fakeArtifactClient) DownloadChunks(_ context.Context, _ string, _ string, w io.Writer) error {
	f.downloadCalls.Add(1)
	f.mu.Lock()
	err := f.downloadErr
	payload := f.downloadPayload
	f.mu.Unlock()
	if err != nil {
		return err
	}
	_, werr := w.Write(payload)
	return werr
}

type capturingReporter struct {
	mu      sync.Mutex
	reports []Report
	err     error
}

func (r *capturingReporter) ReportTaskStatus(_ context.Context, _ string, _ uint64, rpt Report) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reports = append(r.reports, rpt)
	return r.err
}

func (r *capturingReporter) last() Report {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reports) == 0 {
		return Report{}
	}
	return r.reports[len(r.reports)-1]
}

// ------------------------------------------------------------------
// 辅助函数
// ------------------------------------------------------------------

func hexMD5(b []byte) string {
	h := md5.Sum(b)
	return hex.EncodeToString(h[:])
}

func writeBinary(t *testing.T, dir, name string, content []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, content, 0o755); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func newTestUpgrader(t *testing.T, execPath string, client ArtifactClient, rep Reporter, exitCalls *atomic.Int32) *Upgrader {
	t.Helper()
	cfg := Config{
		AgentID:        42,
		ExecutablePath: execPath,
		ExitFunc: func(int) {
			if exitCalls != nil {
				exitCalls.Add(1)
			}
		},
	}
	return NewUpgrader(client, rep, cfg, zap.NewNop())
}

// ------------------------------------------------------------------
// 测试用例
// ------------------------------------------------------------------

func TestUpgrader_AlreadyLatest(t *testing.T) {
	dir := t.TempDir()
	current := []byte("old-agent-binary")
	execPath := writeBinary(t, dir, "ocm-agent", current)

	client := &fakeArtifactClient{}
	rep := &capturingReporter{}
	var exitCalls atomic.Int32

	u := newTestUpgrader(t, execPath, client, rep, &exitCalls)

	if err := u.Execute(context.Background(), "task-1", UpgradeAction{
		MD5:           hexMD5(current),
		TargetVersion: "v1.0.0",
	}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	got := rep.last()
	if got.Status != StatusAlreadyLatest {
		t.Fatalf("status=%q want %q", got.Status, StatusAlreadyLatest)
	}
	if client.downloadCalls.Load() != 0 {
		t.Fatalf("expected no download, got %d", client.downloadCalls.Load())
	}
	if exitCalls.Load() != 0 {
		t.Fatalf("expected no exit, got %d", exitCalls.Load())
	}
}

func TestUpgrader_HappyPath(t *testing.T) {
	dir := t.TempDir()
	oldBin := []byte("old-agent-binary-xyz")
	execPath := writeBinary(t, dir, "ocm-agent", oldBin)

	newBin := []byte("NEW-agent-binary-\x01\x02\x03")
	client := &fakeArtifactClient{downloadPayload: newBin}
	rep := &capturingReporter{}
	var exitCalls atomic.Int32

	u := newTestUpgrader(t, execPath, client, rep, &exitCalls)

	err := u.Execute(context.Background(), "task-2", UpgradeAction{
		MD5:           hexMD5(newBin),
		TargetVersion: "v2.0.0",
		ArtifactID:    "art-2",
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}

	// 磁盘上的二进制必须等于新内容。
	onDisk, err := os.ReadFile(execPath)
	if err != nil {
		t.Fatalf("read exec: %v", err)
	}
	if string(onDisk) != string(newBin) {
		t.Fatalf("binary not replaced: %q", onDisk)
	}

	// 临时文件必须已被重命名移除。
	if _, err := os.Stat(execPath + ".new"); !os.IsNotExist(err) {
		t.Fatalf("temp file still present: %v", err)
	}

	got := rep.last()
	if got.Status != StatusOK || got.Version != "v2.0.0" || got.MD5 != hexMD5(newBin) {
		t.Fatalf("report=%+v", got)
	}
	if got.ReplacedAt == 0 {
		t.Fatalf("ReplacedAt not set")
	}

	// Exit 在 goroutine 上派发；留出一段短窗口等待。
	waitForExit(t, &exitCalls, 1)
}

func TestUpgrader_MD5Mismatch(t *testing.T) {
	dir := t.TempDir()
	oldBin := []byte("old")
	execPath := writeBinary(t, dir, "ocm-agent", oldBin)

	client := &fakeArtifactClient{downloadPayload: []byte("something-else")}
	rep := &capturingReporter{}
	var exitCalls atomic.Int32

	u := newTestUpgrader(t, execPath, client, rep, &exitCalls)

	err := u.Execute(context.Background(), "task-3", UpgradeAction{
		MD5: hexMD5([]byte("expected-new-bytes")), // 与 payload 不同
	})
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	got := rep.last()
	if got.Status != StatusError || got.Reason != ReasonMD5Mismatch {
		t.Fatalf("report=%+v", got)
	}
	if _, err := os.Stat(execPath + ".new"); !os.IsNotExist(err) {
		t.Fatalf("temp file should have been removed: %v", err)
	}
	// 原始二进制保持不变。
	onDisk, _ := os.ReadFile(execPath)
	if string(onDisk) != "old" {
		t.Fatalf("binary unexpectedly changed: %q", onDisk)
	}
	if exitCalls.Load() != 0 {
		t.Fatalf("expected no exit on mismatch")
	}
}

func TestUpgrader_DownloadFailure(t *testing.T) {
	dir := t.TempDir()
	execPath := writeBinary(t, dir, "ocm-agent", []byte("old"))

	client := &fakeArtifactClient{downloadErr: errors.New("conn lost")}
	rep := &capturingReporter{}
	var exitCalls atomic.Int32

	u := newTestUpgrader(t, execPath, client, rep, &exitCalls)

	err := u.Execute(context.Background(), "task-4", UpgradeAction{
		MD5: hexMD5([]byte("new-bytes")),
	})
	if err == nil {
		t.Fatalf("expected error")
	}
	got := rep.last()
	if got.Status != StatusError || got.Reason != ReasonDownloadFailed {
		t.Fatalf("report=%+v", got)
	}
	if _, err := os.Stat(execPath + ".new"); !os.IsNotExist(err) {
		t.Fatalf("temp file should have been removed: %v", err)
	}
	if exitCalls.Load() != 0 {
		t.Fatalf("expected no exit on download failure")
	}
}

func TestUpgrader_ConcurrentRejected(t *testing.T) {
	dir := t.TempDir()
	execPath := writeBinary(t, dir, "ocm-agent", []byte("old"))

	// 慢速下载，使我们能在第一次仍在进行中时发起第二次调用。
	gate := make(chan struct{})
	client := &gatedClient{release: gate, payload: []byte("new-bytes-payload")}
	rep := &capturingReporter{}
	var exitCalls atomic.Int32

	u := NewUpgrader(client, rep, Config{
		AgentID:        7,
		ExecutablePath: execPath,
		ExitFunc:       func(int) { exitCalls.Add(1) },
	}, zap.NewNop())

	// 第一次调用（异步）。
	done := make(chan error, 1)
	go func() {
		done <- u.Execute(context.Background(), "task-A", UpgradeAction{
			MD5: hexMD5([]byte("new-bytes-payload")),
		})
	}()

	// 给第一次 Execute 一点时间抢占 in-flight 标志。
	time.Sleep(20 * time.Millisecond)

	// 第二次调用应当立刻被拒绝。
	err := u.Execute(context.Background(), "task-B", UpgradeAction{
		MD5: hexMD5([]byte("new-bytes-payload")),
	})
	if err == nil {
		t.Fatalf("expected second Execute to be rejected")
	}
	foundInProgress := false
	rep.mu.Lock()
	for _, r := range rep.reports {
		if r.Reason == ReasonInProgress {
			foundInProgress = true
		}
	}
	rep.mu.Unlock()
	if !foundInProgress {
		t.Fatalf("expected at least one %q report", ReasonInProgress)
	}

	close(gate)
	if err := <-done; err != nil {
		t.Fatalf("first Execute failed: %v", err)
	}
}

func TestUpgrader_MissingMD5Rejected(t *testing.T) {
	dir := t.TempDir()
	execPath := writeBinary(t, dir, "ocm-agent", []byte("old"))

	client := &fakeArtifactClient{}
	rep := &capturingReporter{}
	u := newTestUpgrader(t, execPath, client, rep, nil)

	err := u.Execute(context.Background(), "t", UpgradeAction{})
	if err == nil {
		t.Fatalf("expected error for missing md5")
	}
	got := rep.last()
	if got.Status != StatusError || got.Reason != ReasonInternal {
		t.Fatalf("report=%+v", got)
	}
}

// ------------------------------------------------------------------
// gatedClient 是一个 ArtifactClient，其 DownloadChunks 会阻塞在 channel 上
// 直到测试释放它。供 TestUpgrader_ConcurrentRejected 使用。
// ------------------------------------------------------------------

type gatedClient struct {
	release chan struct{}
	payload []byte
}

func (g *gatedClient) QueryByMD5(_ context.Context, _ string) (MetaResult, error) {
	return MetaResult{}, nil
}

func (g *gatedClient) DownloadChunks(ctx context.Context, _ string, _ string, w io.Writer) error {
	select {
	case <-g.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	_, err := w.Write(g.payload)
	return err
}

// waitForExit 轮询 exit 计数器最长 500ms。
func waitForExit(t *testing.T, c *atomic.Int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if c.Load() >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("exit not called within deadline (got %d want %d)", c.Load(), want)
}

// 健康检查：MarshalReport / UnmarshalReport 的往返一致性。
func TestReport_RoundTrip(t *testing.T) {
	in := Report{
		Status:     StatusOK,
		Version:    "v1.2.3",
		MD5:        "abcdef",
		ReplacedAt: 1700000000,
	}
	b, err := MarshalReport(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	out, err := UnmarshalReport(b)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out != in {
		t.Fatalf("roundtrip mismatch: %+v vs %+v", in, out)
	}
}
