// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package upgrade

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	filepb "gitee.com/OpenCloudOS/ocmanager/tms/proto/file"
	"github.com/yi-nology/manage-agent/internal/connector"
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

func (d *fakeDispatcher) deliver(f *protocol.Frame) {
	d.mu.Lock()
	h := d.handlers[f.Type]
	d.mu.Unlock()
	if h != nil {
		h(f)
	}
}

// respondOnce 把 dispatcher 接线为：当 conn 上发出下一个出站帧时，
// 触发投递所提供的响应帧。响应的 SeqID 从入站帧拷贝过来，使客户端
// 能匹配上。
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
		// 在 goroutine 上投递，模拟运行在专用读循环 goroutine 中的
		// 真实 dispatcher。
		go d.deliver(resp)
	}
	conn.mu.Unlock()
}

// ------------------------------------------------------------------
// 测试用例
// ------------------------------------------------------------------

func TestArtifactClient_QueryByMD5_Hit(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	c := NewArtifactClient(conn, d, nil)
	defer c.Close()

	respondOnce(conn, d, protocol.TypeArtifactGetMetaResp, &filepb.QueryByMD5Response{
		Exists:     true,
		Size:       1024,
		ArtifactId: "art-1",
		Code:       filepb.FileSvcErrorCode_OK,
	})

	got, err := c.QueryByMD5(context.Background(), "md5-X")
	if err != nil {
		t.Fatalf("QueryByMD5 err: %v", err)
	}
	if !got.Exists || got.Size != 1024 || got.ArtifactID != "art-1" {
		t.Fatalf("QueryByMD5 got=%+v", got)
	}

	// 验证出站帧确实携带了请求的 md5。
	out := conn.last()
	if out == nil || out.Type != protocol.TypeArtifactGetMeta {
		t.Fatalf("outbound frame: %+v", out)
	}
	req := &filepb.QueryByMD5Request{}
	if err := proto.Unmarshal(out.Payload, req); err != nil {
		t.Fatalf("unmarshal outbound: %v", err)
	}
	if req.GetMd5() != "md5-X" {
		t.Fatalf("outbound md5=%q", req.GetMd5())
	}
}

func TestArtifactClient_QueryByMD5_Miss(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	c := NewArtifactClient(conn, d, nil)
	defer c.Close()

	respondOnce(conn, d, protocol.TypeArtifactGetMetaResp, &filepb.QueryByMD5Response{
		Exists: false,
		Code:   filepb.FileSvcErrorCode_OK,
	})

	got, err := c.QueryByMD5(context.Background(), "md5-missing")
	if err != nil {
		t.Fatalf("QueryByMD5 err: %v", err)
	}
	if got.Exists {
		t.Fatalf("expected Exists=false, got=%+v", got)
	}
}

func TestArtifactClient_QueryByMD5_ErrorFrame(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	c := NewArtifactClient(conn, d, nil)
	defer c.Close()

	respondOnce(conn, d, protocol.TypeArtifactError, &filepb.PutChunkResponse{
		Code:         filepb.FileSvcErrorCode_INTERNAL_ERROR,
		ErrorMessage: "boom",
	})

	_, err := c.QueryByMD5(context.Background(), "md5-X")
	if err == nil || !contains(err.Error(), "INTERNAL_ERROR") {
		t.Fatalf("expected INTERNAL_ERROR, got %v", err)
	}
}

func TestArtifactClient_DownloadChunks_Sequential(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	c := NewArtifactClient(conn, d, nil)
	defer c.Close()

	chunks := [][]byte{
		bytes.Repeat([]byte("a"), 10),
		bytes.Repeat([]byte("b"), 10),
		bytes.Repeat([]byte("c"), 5),
	}
	var call int
	conn.mu.Lock()
	conn.onSend = func(fr *protocol.Frame) {
		idx := call
		call++
		isLast := idx == len(chunks)-1
		resp := &filepb.DownloadResponse{
			Data:      chunks[idx],
			Offset:    int64(idx) * ChunkSize,
			TotalSize: 25,
			IsLast:    isLast,
			Code:      filepb.FileSvcErrorCode_OK,
		}
		body, _ := proto.Marshal(resp)
		go d.deliver(&protocol.Frame{
			Type:    protocol.TypeArtifactChunkResp,
			Version: protocol.ProtocolVersion,
			SeqID:   fr.SeqID,
			Payload: body,
		})
	}
	conn.mu.Unlock()

	var buf bytes.Buffer
	if err := c.DownloadChunks(context.Background(), "md5-X", "", &buf); err != nil {
		t.Fatalf("DownloadChunks err: %v", err)
	}
	want := append(append([]byte{}, chunks[0]...), append(chunks[1], chunks[2]...)...)
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("payload mismatch: got %q want %q", buf.Bytes(), want)
	}
	if call != len(chunks) {
		t.Fatalf("expected %d outbound frames, got %d", len(chunks), call)
	}
}

func TestArtifactClient_DownloadChunks_ErrorFrame(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	c := NewArtifactClient(conn, d, nil)
	defer c.Close()

	respondOnce(conn, d, protocol.TypeArtifactError, &filepb.PutChunkResponse{
		Code:         filepb.FileSvcErrorCode_ARTIFACT_NOT_FOUND,
		ErrorMessage: "gone",
	})

	var buf bytes.Buffer
	err := c.DownloadChunks(context.Background(), "md5-X", "", &buf)
	if err == nil || !contains(err.Error(), "ARTIFACT_NOT_FOUND") {
		t.Fatalf("expected ARTIFACT_NOT_FOUND, got %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected no bytes written, got %d", buf.Len())
	}
}

func TestArtifactClient_DownloadChunks_EmptyNonLastRejected(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	c := NewArtifactClient(conn, d, nil)
	defer c.Close()

	respondOnce(conn, d, protocol.TypeArtifactChunkResp, &filepb.DownloadResponse{
		Data:   nil,
		IsLast: false,
		Code:   filepb.FileSvcErrorCode_OK,
	})

	var buf bytes.Buffer
	err := c.DownloadChunks(context.Background(), "md5-X", "", &buf)
	if err == nil {
		t.Fatalf("expected error for empty non-last chunk, got nil")
	}
}

func TestArtifactClient_QueryByMD5_Timeout(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	c := NewArtifactClient(conn, d, nil)
	c.SetTimeout(20 * time.Millisecond)
	defer c.Close()

	// 没有 onSend 回调 → Gateway 永不响应；客户端应当超时。
	_, err := c.QueryByMD5(context.Background(), "md5-X")
	if err == nil || !contains(err.Error(), "timeout") {
		t.Fatalf("expected timeout error, got %v", err)
	}
}

func TestArtifactClient_SendError(t *testing.T) {
	conn := &fakeConn{err: errors.New("conn closed")}
	d := newFakeDispatcher()
	c := NewArtifactClient(conn, d, nil)
	defer c.Close()

	_, err := c.QueryByMD5(context.Background(), "md5-X")
	if err == nil || !contains(err.Error(), "conn closed") {
		t.Fatalf("expected conn closed, got %v", err)
	}
}

func TestArtifactClient_DispatcherHandlersRegistered(t *testing.T) {
	conn := &fakeConn{}
	d := newFakeDispatcher()
	_ = NewArtifactClient(conn, d, nil)

	for _, ft := range []protocol.FrameType{
		protocol.TypeArtifactGetMetaResp,
		protocol.TypeArtifactChunkResp,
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

// contains 是一个小助手，避免测试引入 `strings` 包。
func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub ||
		len(sub) == 0 || indexOf(s, sub) >= 0)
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

// 编译时守卫：*artifactClient 满足 ArtifactClient 接口。
var _ ArtifactClient = (*artifactClient)(nil)

// 在以 -tags=nolint 运行时屏蔽未使用的 import 警告。
var _ = io.EOF
