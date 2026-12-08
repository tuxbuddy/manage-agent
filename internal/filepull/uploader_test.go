// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package filepull

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/oekit/logx"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	filepb "gitee.com/OpenCloudOS/ocmanager/tms/proto/file"
	"github.com/tuxbuddy/manage-agent/internal/connector"
)

// ------------------------------------------------------------------
// 测试替身
// ------------------------------------------------------------------

type fakeConn struct {
	mu     sync.Mutex
	frames []*protocol.Frame
	onSend func(*protocol.Frame)
	err    error
}

func (f *fakeConn) SendFrame(fr *protocol.Frame) error {
	f.mu.Lock()
	f.frames = append(f.frames, fr)
	cb := f.onSend
	err := f.err
	f.mu.Unlock()
	if cb != nil {
		cb(fr)
	}
	return err
}

func (f *fakeConn) last() *protocol.Frame {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.frames) == 0 {
		return nil
	}
	return f.frames[len(f.frames)-1]
}

// fakeDispatcher 模拟上传器使用的 *connector.Dispatcher 子集。
// 它还满足 handlerSnapshotter，以便测试可以演练 0x3F 后备链。
type fakeDispatcher struct {
	mu       sync.Mutex
	handlers map[protocol.FrameType]connector.FrameHandler
}

func newFakeDispatcher() *fakeDispatcher {
	return &fakeDispatcher{handlers: map[protocol.FrameType]connector.FrameHandler{}}
}

func (d *fakeDispatcher) Register(t protocol.FrameType, h connector.FrameHandler) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.handlers[t] = h
}

func (d *fakeDispatcher) Unregister(t protocol.FrameType) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.handlers, t)
}

// Handler 满足 handlerSnapshotter。
func (d *fakeDispatcher) Handler(t protocol.FrameType) connector.FrameHandler {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.handlers[t]
}

func (d *fakeDispatcher) deliver(f *protocol.Frame) {
	d.mu.Lock()
	h := d.handlers[f.Type]
	d.mu.Unlock()
	if h != nil {
		h(f)
	}
}

// respondOnce：当下一个出站帧被发送时，用匹配的 SeqID 投递 resp。
func respondOnce(conn *fakeConn, d *fakeDispatcher, respType protocol.FrameType, payload proto.Message) {
	body, _ := proto.Marshal(payload)
	conn.mu.Lock()
	conn.onSend = func(fr *protocol.Frame) {
		resp := &protocol.Frame{
			Type:    respType,
			Version: protocol.ProtocolVersion,
			SeqID:   fr.SeqID,
			Payload: body,
		}
		go d.deliver(resp)
	}
	conn.mu.Unlock()
}

// ------------------------------------------------------------------
// 测试用例
// ------------------------------------------------------------------

func TestUploader_BeginUpload(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	u := NewArtifactUploader(conn, d, nil)
	defer u.Close()

	respondOnce(conn, d, protocol.TypeArtifactPutMetaResp, &filepb.BeginUploadResponse{
		UploadToken: "tok-1",
		Code:        filepb.FileSvcErrorCode_OK,
	})

	got, err := u.BeginUpload(context.Background(), 1024, "md5-abc", 42, "file_pull")
	if err != nil {
		t.Fatalf("BeginUpload err: %v", err)
	}
	if got.UploadToken != "tok-1" {
		t.Fatalf("unexpected token: %q", got.UploadToken)
	}
	// 出站帧完整性检查。
	out := conn.last()
	if out == nil || out.Type != protocol.TypeArtifactPutMeta {
		t.Fatalf("outbound frame: %+v", out)
	}
	req := &filepb.BeginUploadRequest{}
	if err := proto.Unmarshal(out.Payload, req); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if req.GetTotalSize() != 1024 || req.GetDeclaredMd5() != "md5-abc" ||
		req.GetTaskId() != 42 || req.GetSource() != "file_pull" {
		t.Fatalf("outbound payload mismatch: %+v", req)
	}
}

func TestUploader_BeginUpload_RejectsEmptyMD5(t *testing.T) {
	u := NewArtifactUploader(&fakeConn{}, newFakeDispatcher(), nil)
	defer u.Close()
	if _, err := u.BeginUpload(context.Background(), 1, "", 0, ""); err == nil {
		t.Fatalf("expected error for empty md5")
	}
}

func TestUploader_BeginUpload_EmptyTokenRejected(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	u := NewArtifactUploader(conn, d, nil)
	defer u.Close()

	respondOnce(conn, d, protocol.TypeArtifactPutMetaResp, &filepb.BeginUploadResponse{
		UploadToken: "",
		Code:        filepb.FileSvcErrorCode_OK,
	})
	if _, err := u.BeginUpload(context.Background(), 1, "md5", 0, ""); err == nil {
		t.Fatalf("expected error on empty upload_token")
	}
}

func TestUploader_PutChunk(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	u := NewArtifactUploader(conn, d, nil)
	defer u.Close()

	respondOnce(conn, d, protocol.TypeArtifactChunkPutResp, &filepb.PutChunkResponse{
		Code: filepb.FileSvcErrorCode_OK,
	})

	err := u.PutChunk(context.Background(), "tok-1", 0, []byte("abc"))
	if err != nil {
		t.Fatalf("PutChunk err: %v", err)
	}
	out := conn.last()
	if out == nil || out.Type != protocol.TypeArtifactChunkPut {
		t.Fatalf("outbound frame: %+v", out)
	}
	req := &filepb.PutChunkRequest{}
	if err := proto.Unmarshal(out.Payload, req); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if req.GetUploadToken() != "tok-1" || req.GetChunkIndex() != 0 || string(req.GetData()) != "abc" {
		t.Fatalf("outbound payload mismatch: %+v", req)
	}
}

func TestUploader_PutChunk_ErrorFrame(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	u := NewArtifactUploader(conn, d, nil)
	defer u.Close()

	respondOnce(conn, d, protocol.TypeArtifactError, &filepb.PutChunkResponse{
		Code:         filepb.FileSvcErrorCode_UNKNOWN_UPLOAD_TOKEN,
		ErrorMessage: "session expired",
	})
	err := u.PutChunk(context.Background(), "tok-1", 0, []byte("x"))
	if err == nil || !contains(err.Error(), "UNKNOWN_UPLOAD_TOKEN") {
		t.Fatalf("expected UNKNOWN_UPLOAD_TOKEN, got %v", err)
	}
}

func TestUploader_FinishUpload(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	u := NewArtifactUploader(conn, d, nil)
	defer u.Close()

	respondOnce(conn, d, protocol.TypeArtifactPutFinishResp, &filepb.FinishUploadResponse{
		ArtifactId: "art-42",
		Md5:        "md5-abc",
		Size:       1024,
		Code:       filepb.FileSvcErrorCode_OK,
	})
	got, err := u.FinishUpload(context.Background(), "tok-1")
	if err != nil {
		t.Fatalf("FinishUpload err: %v", err)
	}
	if got.ArtifactID != "art-42" || got.MD5 != "md5-abc" || got.Size != 1024 {
		t.Fatalf("unexpected result: %+v", got)
	}
}

func TestUploader_FinishUpload_MD5Mismatch(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	u := NewArtifactUploader(conn, d, nil)
	defer u.Close()

	respondOnce(conn, d, protocol.TypeArtifactPutFinishResp, &filepb.FinishUploadResponse{
		Code:         filepb.FileSvcErrorCode_MD5_MISMATCH,
		ErrorMessage: "bad checksum",
	})
	_, err := u.FinishUpload(context.Background(), "tok-1")
	if err == nil || !contains(err.Error(), "MD5_MISMATCH") {
		t.Fatalf("expected MD5_MISMATCH error, got %v", err)
	}
}

func TestUploader_Timeout(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	u := NewArtifactUploader(conn, d, nil)
	u.SetTimeout(20 * time.Millisecond)
	defer u.Close()

	// 没有 onSend 回调 → 网关永不响应。
	_, err := u.BeginUpload(context.Background(), 1, "md5", 0, "")
	if err == nil || !contains(err.Error(), "timeout") {
		t.Fatalf("expected timeout, got %v", err)
	}
}

func TestUploader_SendError(t *testing.T) {
	conn := &fakeConn{err: errors.New("conn closed")}
	d := newFakeDispatcher()
	u := NewArtifactUploader(conn, d, nil)
	defer u.Close()

	if err := u.PutChunk(context.Background(), "tok", 0, []byte("x")); err == nil {
		t.Fatalf("expected send error")
	}
}

func TestUploader_HandlersRegistered(t *testing.T) {
	d := newFakeDispatcher()
	_ = NewArtifactUploader(&fakeConn{}, d, nil)
	for _, ft := range []protocol.FrameType{
		protocol.TypeArtifactPutMetaResp,
		protocol.TypeArtifactChunkPutResp,
		protocol.TypeArtifactPutFinishResp,
		protocol.TypeArtifactError,
	} {
		d.mu.Lock()
		_, ok := d.handlers[ft]
		d.mu.Unlock()
		if !ok {
			t.Fatalf("handler not registered for %s", ft.String())
		}
	}
}

func TestUploader_ErrorFallbackChainedToPreviousHandler(t *testing.T) {
	d := newFakeDispatcher()

	// 预先存在的 0x3F 处理器：统计它收到的 seq=7 帧数。
	var prevCalls int
	var mu sync.Mutex
	prev := func(f *protocol.Frame) {
		if f.SeqID == 7 {
			mu.Lock()
			prevCalls++
			mu.Unlock()
		}
	}
	d.Register(protocol.TypeArtifactError, prev)

	conn := &fakeConn{}
	u := NewArtifactUploader(conn, d, logx.Nop())
	defer u.Close()

	// 投递一个 SeqID 不属于上传器的错误帧（上传器从 2 开始分配；只有在
	// 上传器发出了六个请求时才可能到达 7，我们一个都没发）。它必须被
	// 转发给 prev。
	d.deliver(&protocol.Frame{
		Type:    protocol.TypeArtifactError,
		SeqID:   7,
		Payload: nil,
	})

	// 给投递一点时间（虽然它是通过 deliver 同步的，但保持保守）。
	time.Sleep(5 * time.Millisecond)

	mu.Lock()
	got := prevCalls
	mu.Unlock()
	if got != 1 {
		t.Fatalf("prev handler expected 1 call, got %d", got)
	}
}

func TestUploader_ErrorOwnedBySelfNotForwarded(t *testing.T) {
	d := newFakeDispatcher()

	var prevCalls int
	prev := func(f *protocol.Frame) { prevCalls++ }
	d.Register(protocol.TypeArtifactError, prev)

	conn := &fakeConn{}
	u := NewArtifactUploader(conn, d, logx.Nop())
	defer u.Close()

	// 触发一个 BeginUpload，其响应是带有匹配 SeqID 的错误帧。
	// prev 绝不能被调用。
	respondOnce(conn, d, protocol.TypeArtifactError, &filepb.PutChunkResponse{
		Code:         filepb.FileSvcErrorCode_INTERNAL_ERROR,
		ErrorMessage: "boom",
	})
	_, err := u.BeginUpload(context.Background(), 1, "md5", 0, "")
	if err == nil {
		t.Fatalf("expected error")
	}
	if prevCalls != 0 {
		t.Fatalf("prev handler should not be called for owned seq, got %d", prevCalls)
	}
}

// contains / indexOf 是小助手函数，避免测试引入 `strings` 包导入。
func contains(s, sub string) bool {
	return len(sub) == 0 || indexOf(s, sub) >= 0
}

func indexOf(s, sub string) int {
outer:
	for i := 0; i+len(sub) <= len(s); i++ {
		for j := 0; j < len(sub); j++ {
			if s[i+j] != sub[j] {
				continue outer
			}
		}
		return i
	}
	return -1
}
