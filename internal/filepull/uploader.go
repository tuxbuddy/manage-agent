// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

// Package filepull 实现 agent 端的文件拉取（上传）通道。
//
// 本包与下载侧的 upgrade.ArtifactClient 是一对：两者共用同一条
// Gateway 连接，在 0x30-0x3F 的 artifact 帧族（详见
// docs/pull-based-artifact-protocol.md）上各占一半——ArtifactUploader
// 负责上传方向（0x34 PUT_META、0x36 CHUNK_PUT、0x38 PUT_FINISH）
// 及对应的下行响应（0x35、0x37、0x39）。
//
// 两个包之间的错误处理协作
// --------------------------------------
// 共享的 0x3F ARTIFACT_ERROR 帧是双向的，两个包都需要按 SeqID 路由。
// upgrade.ArtifactClient 在构造时就注册了 0x3F 处理器；为了让两个包
// 不必互相耦合就能共存，NewArtifactUploader 在注册自己的 0x3F
// 处理器之前会先记下既有的处理器；当入站帧的 SeqID 不属于任何上传请求
// 时，转交给该旧处理器作为后备。
package filepull

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	filepb "gitee.com/OpenCloudOS/ocmanager/tms/proto/file"
	"github.com/yi-nology/manage-agent/internal/connector"
)

// DefaultRequestTimeout 是单个上传帧往返的耗时上限。
const DefaultRequestTimeout = 10 * time.Second

// BeginResult 是 ArtifactUploader.BeginUpload 的返回值。
type BeginResult struct {
	UploadToken string
}

// FinishResult 是 ArtifactUploader.FinishUpload 的返回值。
type FinishResult struct {
	ArtifactID string
	MD5        string
	Size       int64
}

// ArtifactUploader 是 FilePuller 所依赖的、可被 mock 的精简接口。
// 这三个方法都是借助共享 Gateway 连接的同步请求/响应调用；任何
// 类型为 TypeArtifactError 的响应帧都会以 Go 错误的形式返回。
type ArtifactUploader interface {
	BeginUpload(ctx context.Context, totalSize int64, declaredMD5 string, taskID int64, source string) (BeginResult, error)
	PutChunk(ctx context.Context, token string, index int32, data []byte) error
	FinishUpload(ctx context.Context, token string) (FinishResult, error)
}

// FrameWriter 是上传器所需的 *connector.Connector 子集。
type FrameWriter interface {
	SendFrame(f *protocol.Frame) error
}

// responseDispatcher 是上传器所用的 *connector.Dispatcher 子集。
type responseDispatcher interface {
	Register(ft protocol.FrameType, h connector.FrameHandler)
	Unregister(ft protocol.FrameType)
}

// errorFallbackSink 让上传器把无法匹配的 0x3F 帧转给另一个已注册的
// 消费者（通常是 upgrade.artifactClient）。*connector.Dispatcher
// 通过一个能记住既有处理器的小助手来满足该接口。
type handlerSnapshotter interface {
	// Handler 返回 ft 当前已注册的处理器；尚未注册时返回 nil。
	Handler(ft protocol.FrameType) connector.FrameHandler
}

// artifactUploader 是 ArtifactUploader 的生产实现。
type artifactUploader struct {
	conn    FrameWriter
	log     *zap.Logger
	timeout time.Duration

	seq atomic.Uint32

	mu      sync.Mutex
	pending map[uint32]chan *protocol.Frame

	// errFallback 是 NewArtifactUploader 接管前的既有 0x3F 处理器
	//（若有）。SeqID 未命中本上传器的入站错误帧会被转给它，使共存
	// 的消费者（例如 upgrade）继续收到属于自己的错误帧。
	errFallback connector.FrameHandler
}

// NewArtifactUploader 构造生产环境的上传器，并在共享 Dispatcher 上
// 注册其下行处理器。调用方必须在关闭时调用 Close 来清理等待中的
// waiter；处理器的注销同样由调用方负责（在测试中 Dispatcher 的寿命
// 可能比上传器更长）。
//
// 当 d 同时实现 handlerSnapshotter 时（生产环境的 Dispatcher 目前
// 不实现，但测试夹具可以实现），既有的 0x3F 处理器会被保留为后备；
// 否则后备为 nil，未匹配的错误帧会以 DEBUG 级别静默丢弃。
func NewArtifactUploader(conn FrameWriter, d responseDispatcher, log *zap.Logger) *artifactUploader {
	if log == nil {
		log = zap.NewNop()
	}
	u := &artifactUploader{
		conn:    conn,
		log:     log,
		timeout: DefaultRequestTimeout,
		pending: make(map[uint32]chan *protocol.Frame),
	}
	u.seq.Store(1)
	if snap, ok := d.(handlerSnapshotter); ok {
		u.errFallback = snap.Handler(protocol.TypeArtifactError)
	}
	if d != nil {
		d.Register(protocol.TypeArtifactPutMetaResp, u.onResponse)
		d.Register(protocol.TypeArtifactChunkPutResp, u.onResponse)
		d.Register(protocol.TypeArtifactPutFinishResp, u.onResponse)
		// 0x3F 处理器链：先尝试我们自己的 pending map，然后回退到
		// 之前的处理器（若存在）。
		d.Register(protocol.TypeArtifactError, u.onError)
	}
	return u
}

// SetTimeout 覆盖每次请求的超时时长；小于等于 0 的值会被忽略。
func (u *artifactUploader) SetTimeout(d time.Duration) {
	if d > 0 {
		u.timeout = d
	}
}

// Close 丢弃所有等待中的 waiter。
func (u *artifactUploader) Close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for seq, ch := range u.pending {
		close(ch)
		delete(u.pending, seq)
	}
}

// onResponse 把响应帧路由给等待对应 frame.SeqID 的 goroutine。
func (u *artifactUploader) onResponse(f *protocol.Frame) {
	if f == nil {
		return
	}
	u.mu.Lock()
	ch, ok := u.pending[f.SeqID]
	u.mu.Unlock()
	if !ok {
		u.log.Debug("upload response with unknown seq, dropping",
			zap.String("type", f.Type.String()),
			zap.Uint32("seq", f.SeqID))
		return
	}
	select {
	case ch <- f:
	default:
		u.log.Debug("upload response waiter busy, dropping",
			zap.String("type", f.Type.String()),
			zap.Uint32("seq", f.SeqID))
	}
}

// onError 处理 0x3F ARTIFACT_ERROR 帧。若 SeqID 命中本上传器的某个
// pending 请求，帧就投递给该请求；否则交给后备处理器（接管前的既有
// 注册者，通常是 upgrade 的 artifactClient）。
func (u *artifactUploader) onError(f *protocol.Frame) {
	if f == nil {
		return
	}
	u.mu.Lock()
	ch, ok := u.pending[f.SeqID]
	u.mu.Unlock()
	if ok {
		select {
		case ch <- f:
		default:
			u.log.Debug("upload error waiter busy, dropping",
				zap.Uint32("seq", f.SeqID))
		}
		return
	}
	if u.errFallback != nil {
		u.errFallback(f)
		return
	}
	u.log.Debug("artifact error with unknown seq and no fallback, dropping",
		zap.Uint32("seq", f.SeqID))
}

// register 分配一个 SeqID 与对应的响应通道；调用方必须配套调用 unregister。
func (u *artifactUploader) register() (uint32, chan *protocol.Frame) {
	seq := u.seq.Add(1)
	ch := make(chan *protocol.Frame, 1)
	u.mu.Lock()
	u.pending[seq] = ch
	u.mu.Unlock()
	return seq, ch
}

func (u *artifactUploader) unregister(seq uint32) {
	u.mu.Lock()
	delete(u.pending, seq)
	u.mu.Unlock()
}

func (u *artifactUploader) send(seq uint32, t protocol.FrameType, req proto.Message) error {
	body, err := proto.Marshal(req)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", t.String(), err)
	}
	return u.conn.SendFrame(&protocol.Frame{
		Type:    t,
		Version: protocol.ProtocolVersion,
		SeqID:   seq,
		Payload: body,
	})
}

func (u *artifactUploader) waitResponse(ctx context.Context, ch chan *protocol.Frame) (*protocol.Frame, error) {
	timer := time.NewTimer(u.timeout)
	defer timer.Stop()
	select {
	case f, ok := <-ch:
		if !ok {
			return nil, errors.New("artifact uploader closed")
		}
		return f, nil
	case <-timer.C:
		return nil, fmt.Errorf("upload response timeout after %s", u.timeout)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// BeginUpload 在 FileSvc 上发起一次分块上传会话，并返回不透明的
// upload_token 供后续 PutChunk / FinishUpload 引用。
func (u *artifactUploader) BeginUpload(ctx context.Context, totalSize int64, declaredMD5 string, taskID int64, source string) (BeginResult, error) {
	if declaredMD5 == "" {
		return BeginResult{}, errors.New("filepull: BeginUpload requires declared_md5")
	}
	if totalSize < 0 {
		return BeginResult{}, errors.New("filepull: BeginUpload requires non-negative total_size")
	}
	seq, ch := u.register()
	defer u.unregister(seq)

	req := &filepb.BeginUploadRequest{
		TotalSize:   totalSize,
		ChunkSize:   int32(DefaultChunkSize),
		DeclaredMd5: declaredMD5,
		TaskId:      taskID,
		Source:      source,
	}
	if err := u.send(seq, protocol.TypeArtifactPutMeta, req); err != nil {
		return BeginResult{}, err
	}
	frame, err := u.waitResponse(ctx, ch)
	if err != nil {
		return BeginResult{}, err
	}
	if frame.Type == protocol.TypeArtifactError {
		return BeginResult{}, decodeError(frame)
	}
	if frame.Type != protocol.TypeArtifactPutMetaResp {
		return BeginResult{}, fmt.Errorf("unexpected frame %s for PutMeta", frame.Type.String())
	}
	resp := &filepb.BeginUploadResponse{}
	if err := proto.Unmarshal(frame.Payload, resp); err != nil {
		return BeginResult{}, fmt.Errorf("decode PutMetaResp: %w", err)
	}
	if code := resp.GetCode(); code != 0 && code != filepb.FileSvcErrorCode_OK {
		return BeginResult{}, fmt.Errorf("filesvc error %s: %s", code.String(), resp.GetErrorMessage())
	}
	if resp.GetUploadToken() == "" {
		return BeginResult{}, errors.New("filesvc returned empty upload_token")
	}
	return BeginResult{UploadToken: resp.GetUploadToken()}, nil
}

// PutChunk 上传由 (token, index) 标识的单个分块。
func (u *artifactUploader) PutChunk(ctx context.Context, token string, index int32, data []byte) error {
	if token == "" {
		return errors.New("filepull: PutChunk requires upload_token")
	}
	if index < 0 {
		return errors.New("filepull: PutChunk requires non-negative index")
	}
	seq, ch := u.register()
	defer u.unregister(seq)

	req := &filepb.PutChunkRequest{
		UploadToken: token,
		ChunkIndex:  index,
		Data:        data,
	}
	if err := u.send(seq, protocol.TypeArtifactChunkPut, req); err != nil {
		return err
	}
	frame, err := u.waitResponse(ctx, ch)
	if err != nil {
		return err
	}
	if frame.Type == protocol.TypeArtifactError {
		return decodeError(frame)
	}
	if frame.Type != protocol.TypeArtifactChunkPutResp {
		return fmt.Errorf("unexpected frame %s for ChunkPut", frame.Type.String())
	}
	resp := &filepb.PutChunkResponse{}
	if err := proto.Unmarshal(frame.Payload, resp); err != nil {
		return fmt.Errorf("decode ChunkPutResp: %w", err)
	}
	if code := resp.GetCode(); code != 0 && code != filepb.FileSvcErrorCode_OK {
		return fmt.Errorf("filesvc error %s: %s", code.String(), resp.GetErrorMessage())
	}
	return nil
}

// FinishUpload 关闭上传会话，由 FileSvc 校验 MD5 并返回所分配的 artifact_id。
func (u *artifactUploader) FinishUpload(ctx context.Context, token string) (FinishResult, error) {
	if token == "" {
		return FinishResult{}, errors.New("filepull: FinishUpload requires upload_token")
	}
	seq, ch := u.register()
	defer u.unregister(seq)

	req := &filepb.FinishUploadRequest{UploadToken: token}
	if err := u.send(seq, protocol.TypeArtifactPutFinish, req); err != nil {
		return FinishResult{}, err
	}
	frame, err := u.waitResponse(ctx, ch)
	if err != nil {
		return FinishResult{}, err
	}
	if frame.Type == protocol.TypeArtifactError {
		return FinishResult{}, decodeError(frame)
	}
	if frame.Type != protocol.TypeArtifactPutFinishResp {
		return FinishResult{}, fmt.Errorf("unexpected frame %s for PutFinish", frame.Type.String())
	}
	resp := &filepb.FinishUploadResponse{}
	if err := proto.Unmarshal(frame.Payload, resp); err != nil {
		return FinishResult{}, fmt.Errorf("decode PutFinishResp: %w", err)
	}
	if code := resp.GetCode(); code != 0 && code != filepb.FileSvcErrorCode_OK {
		return FinishResult{}, fmt.Errorf("filesvc error %s: %s", code.String(), resp.GetErrorMessage())
	}
	if resp.GetArtifactId() == "" {
		return FinishResult{}, errors.New("filesvc returned empty artifact_id")
	}
	return FinishResult{
		ArtifactID: resp.GetArtifactId(),
		MD5:        resp.GetMd5(),
		Size:       resp.GetSize(),
	}, nil
}

// decodeError 把 TypeArtifactError 帧反序列化为带描述信息的 Go 错误。
// 线上信封按 Gateway 设计说明 §D6 复用 filepb.PutChunkResponse。
func decodeError(frame *protocol.Frame) error {
	payload := &filepb.PutChunkResponse{}
	_ = proto.Unmarshal(frame.Payload, payload)
	code := payload.GetCode()
	if code == 0 {
		code = filepb.FileSvcErrorCode_INTERNAL_ERROR
	}
	msg := payload.GetErrorMessage()
	if msg == "" {
		msg = "gateway returned artifact error"
	}
	return fmt.Errorf("artifact error %s: %s", code.String(), msg)
}

// 编译期接口实现守卫。
var _ ArtifactUploader = (*artifactUploader)(nil)
