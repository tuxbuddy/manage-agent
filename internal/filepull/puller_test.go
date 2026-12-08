// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package filepull

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/oekit/logx"
)

// ------------------------------------------------------------------
// fakeUploader（上传器测试替身）
// ------------------------------------------------------------------

type fakeUploader struct {
	mu sync.Mutex

	// 剧本（写一次，读多次）。
	beginErr  error
	chunkErr  error
	finishErr error
	token     string
	artifact  string
	finishMD5 string

	// 捕获到的状态。
	beginCalls  atomic.Int32
	finishCalls atomic.Int32
	chunks      [][]byte
	declared    string
	totalSize   int64
	source      string
}

func (f *fakeUploader) BeginUpload(_ context.Context, total int64, md5Hex string, _ int64, source string) (BeginResult, error) {
	f.beginCalls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.beginErr != nil {
		return BeginResult{}, f.beginErr
	}
	f.declared = md5Hex
	f.totalSize = total
	f.source = source
	tok := f.token
	if tok == "" {
		tok = "tok-fake"
	}
	return BeginResult{UploadToken: tok}, nil
}

func (f *fakeUploader) PutChunk(_ context.Context, _ string, _ int32, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.chunkErr != nil {
		return f.chunkErr
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	f.chunks = append(f.chunks, cp)
	return nil
}

func (f *fakeUploader) FinishUpload(_ context.Context, _ string) (FinishResult, error) {
	f.finishCalls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.finishErr != nil {
		return FinishResult{}, f.finishErr
	}
	art := f.artifact
	if art == "" {
		art = "art-fake"
	}
	return FinishResult{ArtifactID: art, MD5: f.finishMD5, Size: f.totalSize}, nil
}

func (f *fakeUploader) assembled() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out bytes.Buffer
	for _, c := range f.chunks {
		out.Write(c)
	}
	return out.Bytes()
}

// ------------------------------------------------------------------
// capturingReporter（捕获型 Reporter 测试替身）
// ------------------------------------------------------------------

type capturingReporter struct {
	mu      sync.Mutex
	reports []Report
}

func (r *capturingReporter) ReportTaskStatus(_ context.Context, _ string, _ uint64, rpt Report) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reports = append(r.reports, rpt)
	return nil
}

func (r *capturingReporter) last() (Report, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reports) == 0 {
		return Report{}, false
	}
	return r.reports[len(r.reports)-1], true
}

// ------------------------------------------------------------------
// 辅助函数
// ------------------------------------------------------------------

func writeTempFile(t *testing.T, dir, name string, content []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, content, 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func newTestPuller(up ArtifactUploader, rep Reporter) *FilePuller {
	return NewFilePuller(up, rep, Config{AgentID: 9}, logx.Nop())
}

func hexMD5(b []byte) string {
	sum := md5.Sum(b)
	return hex.EncodeToString(sum[:])
}

// ------------------------------------------------------------------
// 测试用例
// ------------------------------------------------------------------

func TestPuller_HappyPath_SingleChunk(t *testing.T) {
	dir := t.TempDir()
	content := []byte("hello world, this is a small file")
	path := writeTempFile(t, dir, "a.log", content)

	up := &fakeUploader{artifact: "art-X"}
	rep := &capturingReporter{}
	p := newTestPuller(up, rep)

	if err := p.Execute(context.Background(), "task-1", FilePullAction{
		LocalPath: path,
	}); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	// Uploader 在一个分块中收到了完整文件（content 小于 64KB）。
	if got := up.assembled(); !bytes.Equal(got, content) {
		t.Fatalf("uploaded bytes mismatch: got %q want %q", got, content)
	}
	if up.beginCalls.Load() != 1 || up.finishCalls.Load() != 1 {
		t.Fatalf("begin=%d finish=%d want 1/1", up.beginCalls.Load(), up.finishCalls.Load())
	}
	if up.declared != hexMD5(content) || up.totalSize != int64(len(content)) {
		t.Fatalf("begin metadata mismatch: md5=%q size=%d", up.declared, up.totalSize)
	}

	rpt, ok := rep.last()
	if !ok || rpt.Status != StatusOK || rpt.ArtifactID != "art-X" ||
		rpt.MD5 != hexMD5(content) || rpt.Size != int64(len(content)) || rpt.Truncated {
		t.Fatalf("report=%+v", rpt)
	}
}

func TestPuller_HappyPath_MultipleChunks(t *testing.T) {
	dir := t.TempDir()
	// 150KB，跨越 3 个分块（64KB + 64KB + 22KB）。
	content := bytes.Repeat([]byte{0xAB}, 150*1024)
	path := writeTempFile(t, dir, "big.bin", content)

	up := &fakeUploader{}
	rep := &capturingReporter{}
	p := newTestPuller(up, rep)

	if err := p.Execute(context.Background(), "task-2", FilePullAction{
		LocalPath: path,
	}); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	if got := up.assembled(); !bytes.Equal(got, content) {
		t.Fatalf("uploaded bytes mismatch: len=%d want=%d", len(got), len(content))
	}
	if n := len(up.chunks); n != 3 {
		t.Fatalf("expected 3 chunks, got %d", n)
	}
	if up.finishCalls.Load() != 1 {
		t.Fatalf("expected 1 FinishUpload, got %d", up.finishCalls.Load())
	}
	rpt, _ := rep.last()
	if rpt.Size != int64(len(content)) || rpt.Truncated {
		t.Fatalf("report=%+v", rpt)
	}
}

func TestPuller_FileNotFound(t *testing.T) {
	up := &fakeUploader{}
	rep := &capturingReporter{}
	p := newTestPuller(up, rep)

	err := p.Execute(context.Background(), "task-3", FilePullAction{
		LocalPath: "/definitely/does/not/exist/xyz.log",
	})
	if err == nil {
		t.Fatalf("expected error")
	}
	if up.beginCalls.Load() != 0 {
		t.Fatalf("uploader must not be called when file missing")
	}
	rpt, _ := rep.last()
	if rpt.Status != StatusError || rpt.Reason != ReasonFileNotFound {
		t.Fatalf("report=%+v", rpt)
	}
}

func TestPuller_Truncation_ActionMaxSize(t *testing.T) {
	dir := t.TempDir()
	content := bytes.Repeat([]byte("X"), 200)
	path := writeTempFile(t, dir, "a.log", content)

	up := &fakeUploader{}
	rep := &capturingReporter{}
	p := newTestPuller(up, rep)

	if err := p.Execute(context.Background(), "task-4", FilePullAction{
		LocalPath: path,
		MaxSize:   64, // 仅读取前 64 字节
	}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	got := up.assembled()
	if len(got) != 64 || !bytes.Equal(got, content[:64]) {
		t.Fatalf("truncation failed: got %d bytes", len(got))
	}
	rpt, _ := rep.last()
	if !rpt.Truncated || rpt.Size != 64 || rpt.MD5 != hexMD5(content[:64]) {
		t.Fatalf("report=%+v", rpt)
	}
}

func TestPuller_Truncation_HardCap(t *testing.T) {
	dir := t.TempDir()
	// 写入比配置的 HardMaxSize 更大的内容。
	content := bytes.Repeat([]byte{1}, 4096)
	path := writeTempFile(t, dir, "a.log", content)

	up := &fakeUploader{}
	rep := &capturingReporter{}
	p := NewFilePuller(up, rep, Config{
		AgentID:     9,
		HardMaxSize: 1024,
	}, logx.Nop())

	if err := p.Execute(context.Background(), "task-5", FilePullAction{
		LocalPath: path,
		// 不传 MaxSize → 应用 HardMaxSize。
	}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	got := up.assembled()
	if len(got) != 1024 {
		t.Fatalf("expected 1024 bytes, got %d", len(got))
	}
	rpt, _ := rep.last()
	if !rpt.Truncated || rpt.Size != 1024 {
		t.Fatalf("report=%+v", rpt)
	}
}

func TestPuller_UploadFailure_AtBegin(t *testing.T) {
	dir := t.TempDir()
	path := writeTempFile(t, dir, "a.log", []byte("hello"))

	up := &fakeUploader{beginErr: errors.New("gateway down")}
	rep := &capturingReporter{}
	p := newTestPuller(up, rep)

	if err := p.Execute(context.Background(), "task-6", FilePullAction{
		LocalPath: path,
	}); err == nil {
		t.Fatalf("expected error")
	}
	rpt, _ := rep.last()
	if rpt.Status != StatusError || rpt.Reason != ReasonUploadFailed {
		t.Fatalf("report=%+v", rpt)
	}
}

func TestPuller_UploadFailure_AtChunk(t *testing.T) {
	dir := t.TempDir()
	// 两个分块，触发分块错误路径而不是 begin。
	path := writeTempFile(t, dir, "a.log", bytes.Repeat([]byte{1}, 100*1024))

	up := &fakeUploader{chunkErr: errors.New("conn reset")}
	rep := &capturingReporter{}
	p := newTestPuller(up, rep)

	if err := p.Execute(context.Background(), "task-7", FilePullAction{
		LocalPath: path,
	}); err == nil {
		t.Fatalf("expected error")
	}
	if up.finishCalls.Load() != 0 {
		t.Fatalf("FinishUpload must not be called on chunk error")
	}
	rpt, _ := rep.last()
	if rpt.Status != StatusError || rpt.Reason != ReasonUploadFailed {
		t.Fatalf("report=%+v", rpt)
	}
}

func TestPuller_UploadFailure_AtFinish(t *testing.T) {
	dir := t.TempDir()
	path := writeTempFile(t, dir, "a.log", []byte("hello"))

	up := &fakeUploader{finishErr: errors.New("md5 mismatch")}
	rep := &capturingReporter{}
	p := newTestPuller(up, rep)

	if err := p.Execute(context.Background(), "task-8", FilePullAction{
		LocalPath: path,
	}); err == nil {
		t.Fatalf("expected error")
	}
	rpt, _ := rep.last()
	if rpt.Status != StatusError || rpt.Reason != ReasonUploadFailed {
		t.Fatalf("report=%+v", rpt)
	}
}

func TestPuller_EmptyLocalPathRejected(t *testing.T) {
	up := &fakeUploader{}
	rep := &capturingReporter{}
	p := newTestPuller(up, rep)

	if err := p.Execute(context.Background(), "task-9", FilePullAction{}); err == nil {
		t.Fatalf("expected error on empty local_path")
	}
	if up.beginCalls.Load() != 0 {
		t.Fatalf("uploader must not be called")
	}
	rpt, _ := rep.last()
	if rpt.Reason != ReasonInternal {
		t.Fatalf("report=%+v", rpt)
	}
}

func TestPuller_SourceOverride(t *testing.T) {
	dir := t.TempDir()
	path := writeTempFile(t, dir, "a.log", []byte("z"))

	up := &fakeUploader{}
	rep := &capturingReporter{}
	p := newTestPuller(up, rep)

	if err := p.Execute(context.Background(), "task-10", FilePullAction{
		LocalPath: path,
		Source:    "custom-source",
	}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if up.source != "custom-source" {
		t.Fatalf("source override not propagated: %q", up.source)
	}
}

func TestPuller_DefaultSource(t *testing.T) {
	dir := t.TempDir()
	path := writeTempFile(t, dir, "a.log", []byte("z"))

	up := &fakeUploader{}
	rep := &capturingReporter{}
	p := newTestPuller(up, rep)

	if err := p.Execute(context.Background(), "task-11", FilePullAction{
		LocalPath: path,
	}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if up.source != "file_pull" {
		t.Fatalf("default source mismatch: %q", up.source)
	}
}

func TestReport_RoundTrip(t *testing.T) {
	in := Report{Status: StatusOK, ArtifactID: "a", MD5: "m", Size: 7, Truncated: true}
	b, err := MarshalReport(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	out, err := UnmarshalReport(b)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out != in {
		t.Fatalf("roundtrip: %+v vs %+v", in, out)
	}
}
