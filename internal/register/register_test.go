// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package register

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	assetpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/asset"
)

// fakeConn 实现 FrameConn；一次 SendFrame + 一次预置响应 ReadFrame。
type fakeConn struct {
	sent *protocol.Frame
	resp *protocol.Frame
	// 如果需要模拟 ReadFrame 错误，置 readErr。
	readErr error
}

func (f *fakeConn) SendFrame(frame *protocol.Frame) error {
	f.sent = frame
	return nil
}

func (f *fakeConn) ReadFrame() (*protocol.Frame, error) {
	if f.readErr != nil {
		return nil, f.readErr
	}
	return f.resp, nil
}

func mustMarshal(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func TestExecute_SuccessWithRegisterResp(t *testing.T) {
	dir := t.TempDir()
	resp := &assetpb.RegisterResponse{
		Success:   true,
		AgentId:   777,
		CertPem:   []byte("CERT"),
		KeyPem:    []byte("KEY"),
		CaCertPem: []byte("CA"),
	}
	fc := &fakeConn{resp: &protocol.Frame{
		Type:    protocol.TypeRegisterResp,
		Version: protocol.ProtocolVersion,
		SeqID:   1,
		Payload: mustMarshal(t, resp),
	}}
	r := New(fc, dir, "uuid-1", "1.2.3.4", "aa:bb:cc:dd:ee:ff", zap.NewNop())
	id, err := r.Execute()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if id != 777 {
		t.Fatalf("agent_id mismatch: %d", id)
	}
	// 持久化校验
	if b, err := os.ReadFile(filepath.Join(dir, "client.crt")); err != nil || string(b) != "CERT" {
		t.Fatalf("client.crt not persisted: %v, %q", err, string(b))
	}
}

// TypeError 帧必须被识别，并把 payload 分类字符串塞进 error。
func TestExecute_TypeErrorFrameSurfacesPayload(t *testing.T) {
	fc := &fakeConn{resp: &protocol.Frame{
		Type:    protocol.TypeError,
		Version: protocol.ProtocolVersion,
		SeqID:   1,
		Payload: []byte("backend unavailable"),
	}}
	r := New(fc, t.TempDir(), "u", "ip", "mac", zap.NewNop())
	_, err := r.Execute()
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "backend unavailable") {
		t.Fatalf("error should contain payload class, got: %v", err)
	}
	if !strings.Contains(err.Error(), "error frame") {
		t.Fatalf("error should mention TypeError, got: %v", err)
	}
}

// 不是 TypeRegisterResp / TypeError 的响应必须被拒绝，不会尝试去 Unmarshal。
func TestExecute_UnexpectedFrameTypeRejected(t *testing.T) {
	fc := &fakeConn{resp: &protocol.Frame{
		Type:    protocol.TypeHeartbeat, // 一个任意的非响应类型
		Version: protocol.ProtocolVersion,
		SeqID:   1,
		Payload: []byte{0x00},
	}}
	r := New(fc, t.TempDir(), "u", "ip", "mac", zap.NewNop())
	_, err := r.Execute()
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "unexpected response frame type") {
		t.Fatalf("error should mention unexpected type, got: %v", err)
	}
}

// 业务失败（Success=false）仍然以 error 形式返回，且 ErrorMessage 被透传。
func TestExecute_BusinessFailurePropagatesErrorMessage(t *testing.T) {
	resp := &assetpb.RegisterResponse{Success: false, ErrorMessage: "asset-not-found"}
	fc := &fakeConn{resp: &protocol.Frame{
		Type:    protocol.TypeRegisterResp,
		Version: protocol.ProtocolVersion,
		SeqID:   1,
		Payload: mustMarshal(t, resp),
	}}
	r := New(fc, t.TempDir(), "u", "ip", "mac", zap.NewNop())
	_, err := r.Execute()
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "asset-not-found") {
		t.Fatalf("error should include ErrorMessage, got: %v", err)
	}
}

func TestExecute_ReadFrameErrorSurfaced(t *testing.T) {
	fc := &fakeConn{readErr: fmt.Errorf("EOF")}
	r := New(fc, t.TempDir(), "u", "ip", "mac", zap.NewNop())
	_, err := r.Execute()
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "read register response") {
		t.Fatalf("error should mention read failure, got: %v", err)
	}
}

// persistCert 中 os.MkdirAll 的错误应被检查并以带上下文的方式返回，
// 而非被忽略后由后续 WriteFile 报出难以定位的 "no such file or directory"。
func TestPersistCert_MkdirAllErrorChecked(t *testing.T) {
	// 在普通文件下创建子目录会失败，使 os.MkdirAll 返回错误。
	fileDir := t.TempDir()
	blocker := filepath.Join(fileDir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatalf("setup: %v", err)
	}
	r := New(&fakeConn{}, filepath.Join(blocker, "sub"), "u", "ip", "mac", zap.NewNop())
	err := r.persistCert([]byte("CERT"), []byte("KEY"), []byte("CA"))
	if err == nil {
		t.Fatal("expected error when MkdirAll fails")
	}
	if !strings.Contains(err.Error(), "failed to create cert data dir") {
		t.Fatalf("error should mention data dir creation failure, got: %v", err)
	}
}
