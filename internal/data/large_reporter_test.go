// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package data

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/oekit/logx"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	commonpb "gitee.com/OpenCloudOS/ocmanager/tms/proto/common"
	datapb "gitee.com/OpenCloudOS/ocmanager/tms/proto/data"
)

// fakeSender 捕获 reporter 发送的帧，并提供一个钩子让"服务端"
// goroutine 进行响应。
type fakeSender struct {
	mu     sync.Mutex
	sent   []*protocol.Frame
	onSend func(frame *protocol.Frame) // 在存储之前同步调用
	failOn map[uint64]int              // fragment_id -> 模拟剩余的失败次数（超时）
}

func (f *fakeSender) SendFrame(frame *protocol.Frame) error {
	f.mu.Lock()
	// 深拷贝 payload，使迟到的断言能看到当时实际发送的内容。
	clone := &protocol.Frame{
		Type:    frame.Type,
		Version: frame.Version,
		SeqID:   frame.SeqID,
		Payload: append([]byte(nil), frame.Payload...),
	}
	f.sent = append(f.sent, clone)
	cb := f.onSend
	f.mu.Unlock()
	if cb != nil {
		cb(clone)
	}
	return nil
}

func (f *fakeSender) TriggerReconnect(reason string) {
	// test fake: no-op
}

func (f *fakeSender) framesOfType(ft protocol.FrameType) []*protocol.Frame {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*protocol.Frame
	for _, fr := range f.sent {
		if fr.Type == ft {
			out = append(out, fr)
		}
	}
	return out
}

func newTestLargeReporter(t *testing.T, cfg LargeReporterConfig) (*LargeReporter, *fakeSender, *OngoingStore) {
	t.Helper()
	log := logx.Nop()
	dir := t.TempDir()
	store, err := NewOngoingStore(filepath.Join(dir, "ongoing.db"))
	if err != nil {
		t.Fatalf("NewOngoingStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	fs := &fakeSender{}
	lr := NewLargeReporter(fs, store, 10086, cfg, log)
	return lr, fs, store
}

// feedFrame 合成一个服务端侧的帧，并通过对应的下行处理器投递给 reporter。
func feedFrame(r *LargeReporter, ft protocol.FrameType, payload proto.Message) {
	bytes, _ := proto.Marshal(payload)
	frame := &protocol.Frame{Type: ft, Version: protocol.ProtocolVersion, Payload: bytes}
	switch ft {
	case protocol.TypeDataReqNewResp:
		r.onReqNewResp(frame)
	case protocol.TypeDataRequireFrag:
		r.onRequireFrag(frame)
	case protocol.TypeDataUploadFragResp:
		r.onUploadFragResp(frame)
	case protocol.TypeDataFinish:
		r.onFinish(frame)
	case protocol.TypeDataRestart:
		r.onRestart(frame)
	case protocol.TypeDataError:
		r.onError(frame)
	}
}

// TestLargeReporter_HappyPath_TwoFragments 完整端到端演练 2 分片正常路径
// （规范 agent-large-data-pull-client §"正常路径"）。
func TestLargeReporter_HappyPath_TwoFragments(t *testing.T) {
	cfg := DefaultLargeReporterConfig()
	cfg.ReqNewWaitTimeout = 500 * time.Millisecond
	cfg.PerFragmentTimeout = 500 * time.Millisecond
	lr, fs, store := newTestLargeReporter(t, cfg)

	// 16 字节，分片大小 8 ⇒ 2 个分片。
	payload := []byte("ABCDEFGH12345678")
	md5sum := md5.Sum(payload)
	md5Hex := hex.EncodeToString(md5sum[:])

	// 服务端剧本：DATA_REQ_NEW 时投递 REQ_NEW_RESP(task=77,offset=0,size=8,frag=0)；
	// 第 0 片 DATA_UPLOAD_FRAG 时投递 UPLOAD_FRAG_RESP(REQUIRE_NEXT) + REQUIRE_FRAG(offset=8,size=8,frag=1)；
	// 第 1 片 DATA_UPLOAD_FRAG 时投递 DATA_FINISH(task=77)。
	var step int
	fs.mu.Lock()
	fs.onSend = func(frame *protocol.Frame) {
		switch step {
		case 0:
			if frame.Type != protocol.TypeDataReqNew {
				t.Errorf("step 0: type=%s, want DATA_REQ_NEW", frame.Type)
			}
			go feedFrame(lr, protocol.TypeDataReqNewResp, &datapb.DataReqNewRespPayload{
				Status: datapb.SessionStatus_SESSION_STATUS_REQUIRE_FRAGMENT,
				TaskId: 77, Offset: 0, Size: 8, FragmentId: 0,
			})
		case 1:
			if frame.Type != protocol.TypeDataUploadFrag {
				t.Errorf("step 1: type=%s, want DATA_UPLOAD_FRAG", frame.Type)
			}
			go func() {
				feedFrame(lr, protocol.TypeDataUploadFragResp, &datapb.DataUploadFragRespPayload{
					Status: datapb.SessionStatus_SESSION_STATUS_REQUIRE_NEXT,
					TaskId: 77, Offset: 8, Size: 8, FragmentId: 1,
				})
				feedFrame(lr, protocol.TypeDataRequireFrag, &datapb.DataRequireFragPayload{
					TaskId: 77, Offset: 8, Size: 8, FragmentId: 1,
				})
			}()
		case 2:
			if frame.Type != protocol.TypeDataUploadFrag {
				t.Errorf("step 2: type=%s, want DATA_UPLOAD_FRAG", frame.Type)
			}
			go feedFrame(lr, protocol.TypeDataFinish, &datapb.DataFinishPayload{TaskId: 77})
		}
		step++
	}
	fs.mu.Unlock()

	if err := lr.Report(payload, 123, "/tmp/data-123"); err != nil {
		t.Fatalf("Report: %v", err)
	}
	_ = md5Hex // 健康检查：reporter 内部会自行计算 md5

	// 必须发送了两个 fragment_id 正确的 DATA_UPLOAD_FRAG 帧。
	uploads := fs.framesOfType(protocol.TypeDataUploadFrag)
	if len(uploads) != 2 {
		t.Fatalf("uploads = %d, want 2", len(uploads))
	}
	// 成功后 store 必须为空。
	rows, _ := store.All()
	if len(rows) != 0 {
		t.Errorf("store rows after FINISH = %d, want 0", len(rows))
	}
}

func TestLargeReporter_DirectRequireFragAfterUpload(t *testing.T) {
	cfg := DefaultLargeReporterConfig()
	cfg.PerFragmentTimeout = 100 * time.Millisecond
	sender := &fakeSender{}
	reporter := NewLargeReporter(sender, nil, 10086, cfg, logx.Nop())
	inbox := make(chan *protocol.Frame, 1)

	payload, err := proto.Marshal(&datapb.DataRequireFragPayload{
		TaskId: 77, Offset: 8, Size: 8, FragmentId: 1,
	})
	if err != nil {
		t.Fatalf("marshal DATA_REQUIRE_FRAG: %v", err)
	}
	inbox <- &protocol.Frame{Type: protocol.TypeDataRequireFrag, Payload: payload}

	err = reporter.sendFragmentWithRetry(inbox, &datapb.DataUploadFragPayload{
		TaskId: 77, Offset: 0, Size: 8, FragmentId: 0, Data: []byte("ABCDEFGH"),
	}, 77)
	if err != nil {
		t.Fatalf("sendFragmentWithRetry: %v", err)
	}

	next := reporter.nextInstruction(77)
	if next.status != sessionRequireNext || next.offset != 8 || next.size != 8 || next.fragID != 1 {
		t.Fatalf("next instruction = %+v, want fragment 1 at offset 8", next)
	}
}

// TestLargeReporter_OversizeRejected 覆盖规范 §"超尺寸载荷硬拒绝"。
func TestLargeReporter_OversizeRejected(t *testing.T) {
	cfg := DefaultLargeReporterConfig()
	cfg.MaxDataSize = 100
	lr, _, _ := newTestLargeReporter(t, cfg)
	err := lr.Report(make([]byte, 101), 1, "")
	if err == nil {
		t.Fatalf("expected error on oversize")
	}
}

// TestLargeReporter_RestartFlow 覆盖规范 §"RESTART 清状态后重试一次"：
// 第一次尝试返回 RESTART，第二次尝试完成。
func TestLargeReporter_RestartFlow(t *testing.T) {
	cfg := DefaultLargeReporterConfig()
	cfg.ReqNewWaitTimeout = 500 * time.Millisecond
	cfg.PerFragmentTimeout = 500 * time.Millisecond
	cfg.RestartRetries = 1
	lr, fs, _ := newTestLargeReporter(t, cfg)

	payload := []byte("ABCDEFGH")
	var step int
	fs.mu.Lock()
	fs.onSend = func(frame *protocol.Frame) {
		switch step {
		case 0: // 首次 REQ_NEW ⇒ RESTART
			if frame.Type == protocol.TypeDataReqNew {
				go feedFrame(lr, protocol.TypeDataReqNewResp, &datapb.DataReqNewRespPayload{
					Status: datapb.SessionStatus_SESSION_STATUS_RESTART,
					ErrMsg: "1001: simulated",
				})
			}
		case 1: // 第二次 REQ_NEW ⇒ REQUIRE_FRAGMENT
			if frame.Type == protocol.TypeDataReqNew {
				go feedFrame(lr, protocol.TypeDataReqNewResp, &datapb.DataReqNewRespPayload{
					Status: datapb.SessionStatus_SESSION_STATUS_REQUIRE_FRAGMENT,
					TaskId: 88, Offset: 0, Size: 8, FragmentId: 0,
				})
			}
		case 2: // 单分片上传 ⇒ FINISH
			if frame.Type == protocol.TypeDataUploadFrag {
				go feedFrame(lr, protocol.TypeDataFinish, &datapb.DataFinishPayload{TaskId: 88})
			}
		}
		step++
	}
	fs.mu.Unlock()

	if err := lr.Report(payload, 123, ""); err != nil {
		t.Fatalf("Report: %v", err)
	}
	// 恰好发出了两次 REQ_NEW 帧（首次 + 重试）。
	if got := len(fs.framesOfType(protocol.TypeDataReqNew)); got != 2 {
		t.Errorf("DATA_REQ_NEW count = %d, want 2", got)
	}
}

// TestLargeReporter_FragmentRetryOnTimeout 覆盖规范 §"分片超时重试"。
func TestLargeReporter_FragmentRetryOnTimeout(t *testing.T) {
	cfg := DefaultLargeReporterConfig()
	cfg.ReqNewWaitTimeout = 500 * time.Millisecond
	cfg.PerFragmentTimeout = 30 * time.Millisecond
	cfg.PerFragmentRetries = 2
	lr, fs, _ := newTestLargeReporter(t, cfg)

	payload := []byte("ABCDEFGH")
	var step int32 // 不需要 atomic；send 是串行化的
	fs.mu.Lock()
	fs.onSend = func(frame *protocol.Frame) {
		switch frame.Type {
		case protocol.TypeDataReqNew:
			go feedFrame(lr, protocol.TypeDataReqNewResp, &datapb.DataReqNewRespPayload{
				Status: datapb.SessionStatus_SESSION_STATUS_REQUIRE_FRAGMENT,
				TaskId: 77, Offset: 0, Size: 8, FragmentId: 0,
			})
		case protocol.TypeDataUploadFrag:
			step++
			if step >= 2 { // 仅第 2 次尝试时回应 ⇒ 观察到一次重试
				go feedFrame(lr, protocol.TypeDataFinish, &datapb.DataFinishPayload{TaskId: 77})
			}
		}
	}
	fs.mu.Unlock()

	if err := lr.Report(payload, 42, ""); err != nil {
		t.Fatalf("Report: %v", err)
	}
	if uploads := fs.framesOfType(protocol.TypeDataUploadFrag); len(uploads) < 2 {
		t.Errorf("upload frame count = %d, want >= 2 (at least one retry)", len(uploads))
	}
}

// TestLargeReporter_DirectionInvariant_RefuseDownlink 覆盖规范
// frame-protocol-large-data §"Agent 拒绝写出下行专用帧"。
func TestLargeReporter_DirectionInvariant_RefuseDownlink(t *testing.T) {
	cfg := DefaultLargeReporterConfig()
	lr, fs, _ := newTestLargeReporter(t, cfg)
	err := lr.sendFrame(protocol.TypeDataFinish, &datapb.DataFinishPayload{TaskId: 1})
	if err == nil {
		t.Fatalf("expected direction-violation error when sending DATA_FINISH")
	}
	if len(fs.framesOfType(protocol.TypeDataFinish)) != 0 {
		t.Errorf("downlink frame leaked through sendFrame")
	}
}

// TestLargeReporter_EmitsErrorOnRetryExhaustion 覆盖规范 §"重试预算耗尽"。
func TestLargeReporter_EmitsErrorOnRetryExhaustion(t *testing.T) {
	cfg := DefaultLargeReporterConfig()
	cfg.ReqNewWaitTimeout = 200 * time.Millisecond
	cfg.PerFragmentTimeout = 20 * time.Millisecond
	cfg.PerFragmentRetries = 1
	cfg.RestartRetries = 0
	lr, fs, _ := newTestLargeReporter(t, cfg)

	payload := []byte("ABCDEFGH")
	fs.mu.Lock()
	fs.onSend = func(frame *protocol.Frame) {
		if frame.Type == protocol.TypeDataReqNew {
			go feedFrame(lr, protocol.TypeDataReqNewResp, &datapb.DataReqNewRespPayload{
				Status: datapb.SessionStatus_SESSION_STATUS_REQUIRE_FRAGMENT,
				TaskId: 11, Offset: 0, Size: 8, FragmentId: 0,
			})
		}
		// DATA_UPLOAD_FRAG 永不应答 ⇒ 触发重试 + error 发射。
	}
	fs.mu.Unlock()

	err := lr.Report(payload, 42, "")
	if err == nil {
		t.Fatalf("expected error on retry exhaustion")
	}
	if len(fs.framesOfType(protocol.TypeDataError)) == 0 {
		t.Errorf("expected DATA_ERROR emission on retry exhaustion")
	}
}

// TestLargeReporter_HashMD5Stable 用 crypto/md5 作为基准来检测 hashMD5
// 是否存在意外漂移。
func TestLargeReporter_HashMD5Stable(t *testing.T) {
	for _, input := range [][]byte{nil, []byte(""), []byte("hello"), []byte("12345678")} {
		want := md5.Sum(input)
		wantHex := hex.EncodeToString(want[:])
		if got := hashMD5(input); got != wantHex {
			t.Errorf("hashMD5(%q) = %s, want %s", input, got, wantHex)
		}
	}
}

// 确保 commonpb 被引用（防止 gofumpt 删除 import）。
var _ = &commonpb.AgentIdentity{AgentId: 1}
var _ = errors.New
