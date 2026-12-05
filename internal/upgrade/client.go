// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

// Package upgrade 实现 agent 端的自升级通道。
//
// ArtifactClient 封装 Artifact 帧协议（0x30-0x3F，参见
// docs/pull-based-artifact-protocol.md），并向 Upgrader 暴露同步的拉取
// API（QueryByMD5 / DownloadChunks）。它通过在共享的 Dispatcher 上
// 注册下行处理器，复用 Connector 的单一读取流；每个出站帧都会分配一个
// SeqID，用于把对应的响应路由回等待中的 goroutine。
//
// 具体实现除了维护 pending 请求映射之外刻意保持无状态——没有会话、
// 没有长生命周期游标；每次调用都是带有自身超时的、自包含的请求/响应。
package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	filepb "gitee.com/OpenCloudOS/ocmanager/tms/proto/file"
	"github.com/yi-nology/manage-agent/internal/connector"
)

// ChunkSize 是每次 ArtifactChunkReq 请求的字节数。
// 64 KB 远低于 pkg/protocol.MaxFrameSize (8 MB) 上限，
// 是吞吐与内存占用的折中。
const ChunkSize = 64 * 1024

// DefaultRequestTimeout 是单次 QueryByMD5 / 分块下载往返调用的上限。
// 对于较大制品（数 MB 级），需要足够时间完成分块下载，同时容忍网络抖动。
const DefaultRequestTimeout = 5 * time.Minute

// MetaResult 是 QueryByMD5 解析后的响应。
type MetaResult struct {
	Exists     bool
	Size       int64
	ArtifactID string
}

// ArtifactClient 是 Upgrader 所依赖的、可被 mock 的精简接口。
//
// QueryByMD5 询问 Gateway（作为 FileSvc 的代理）某个给定 MD5 的物料
// 是否存在，并返回其大小。
//
// DownloadChunks 拉取由 md5 标识（当 md5 为空且 artifactID 非空时
// 使用 artifactID）的完整物料字节流，并按顺序写入 w。它必须阻塞直到
// 最后一片被写入，或在不再写入更多字节的情况下返回错误。
type ArtifactClient interface {
	QueryByMD5(ctx context.Context, md5 string) (MetaResult, error)
	DownloadChunks(ctx context.Context, md5, artifactID string, w io.Writer) error
}

// FrameWriter 是客户端所需的 *connector.Connector 的子集。
// 抽出该接口便于单元测试通过基于 channel 的 fake 注入，无需真实 TCP
// 连接。
type FrameWriter interface {
	SendFrame(f *protocol.Frame) error
}

// responseDispatcher 是客户端使用的 *connector.Dispatcher 的子集。
// 声明为接口可以让测试夹具不必引入 Dispatcher 的 TLS / 连接管线。
type responseDispatcher interface {
	Register(ft protocol.FrameType, h connector.FrameHandler)
	Unregister(ft protocol.FrameType)
}

// artifactClient 是生产实现。它在 agent 启动时构造一次，并被所有
// 并发的物料操作共享。
type artifactClient struct {
	conn    FrameWriter
	log     *zap.Logger
	timeout time.Duration

	seq atomic.Uint32

	mu      sync.Mutex
	pending map[uint32]chan *protocol.Frame
}

// NewArtifactClient 构造生产环境的 ArtifactClient，并在共享的 Dispatcher
// 上注册其下行处理器。调用方必须在关闭时调用 Close 注销这些处理器
// （否则 Dispatcher 会持续向陈旧的 map 投递帧）。
//
// log 为 nil 时使用 no-op 日志记录器。
func NewArtifactClient(conn FrameWriter, d responseDispatcher, log *zap.Logger) *artifactClient {
	if log == nil {
		log = zap.NewNop()
	}
	c := &artifactClient{
		conn:    conn,
		log:     log,
		timeout: DefaultRequestTimeout,
		pending: make(map[uint32]chan *protocol.Frame),
	}
	// 用非零值播种 SeqID，避免与某些处理器中观察到的"0 表示未设置"的
	// 历史约定相冲突。
	c.seq.Store(1)
	if d != nil {
		d.Register(protocol.TypeArtifactGetMetaResp, c.onResponse)
		d.Register(protocol.TypeArtifactChunkResp, c.onResponse)
		d.Register(protocol.TypeArtifactError, c.onResponse)
	}
	return c
}

// SetTimeout 覆盖每个请求的超时（仅供测试使用；零或负值将被忽略）。
func (c *artifactClient) SetTimeout(d time.Duration) {
	if d > 0 {
		c.timeout = d
	}
}

// Close 丢弃所有待处理的 waiter，且是幂等的。它不负责注销 Dispatcher
// 处理器——接线方拥有那个调用，因为 Dispatcher 在测试中可能比 Client
// 寿命更长。
func (c *artifactClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for seq, ch := range c.pending {
		close(ch)
		delete(c.pending, seq)
	}
}

// onResponse 由 Dispatcher 为每个下行物料帧调用。它会把帧转发给等待
// frame.SeqID 的 goroutine；未知 SeqID 以 DEBUG 级别记录并丢弃
// （很可能是调用方超时之后才到达的迟到响应）。
func (c *artifactClient) onResponse(f *protocol.Frame) {
	if f == nil {
		return
	}
	c.mu.Lock()
	ch, ok := c.pending[f.SeqID]
	c.mu.Unlock()
	if !ok {
		c.log.Debug("artifact response with unknown seq, dropping",
			zap.String("type", f.Type.String()),
			zap.Uint32("seq", f.SeqID))
		return
	}
	// 非阻塞发送；若 waiter 已经放弃，我们绝不能阻塞 Dispatcher 的读
	// 循环。
	select {
	case ch <- f:
	default:
		c.log.Debug("artifact response waiter busy, dropping",
			zap.String("type", f.Type.String()),
			zap.Uint32("seq", f.SeqID))
	}
}

// register 分配一个 SeqID 与对应的响应通道。调用方必须用 defer
// 调用 unregister 以删除条目。
func (c *artifactClient) register() (uint32, chan *protocol.Frame) {
	seq := c.seq.Add(1)
	ch := make(chan *protocol.Frame, 1)
	c.mu.Lock()
	c.pending[seq] = ch
	c.mu.Unlock()
	return seq, ch
}

func (c *artifactClient) unregister(seq uint32) {
	c.mu.Lock()
	delete(c.pending, seq)
	c.mu.Unlock()
}

// send 把 req 编码为指定类型的帧并写入连接。它不会等待响应。
func (c *artifactClient) send(seq uint32, t protocol.FrameType, req proto.Message) error {
	body, err := proto.Marshal(req)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", t.String(), err)
	}
	return c.conn.SendFrame(&protocol.Frame{
		Type:    t,
		Version: protocol.ProtocolVersion,
		SeqID:   seq,
		Payload: body,
	})
}

// waitResponse 阻塞直到 ch 上有帧到达、context 被取消或单次调用超时。
// 分别返回 ErrTimeout 与 ctx.Err()。
func (c *artifactClient) waitResponse(ctx context.Context, ch chan *protocol.Frame) (*protocol.Frame, error) {
	timer := time.NewTimer(c.timeout)
	defer timer.Stop()
	select {
	case f, ok := <-ch:
		if !ok {
			return nil, errors.New("artifact client closed")
		}
		return f, nil
	case <-timer.C:
		return nil, fmt.Errorf("artifact response timeout after %s", c.timeout)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// QueryByMD5 询问 Gateway/FileSvc 给定 MD5 的物料是否存在并返回其元
// 信息。物料缺失时报告为 MetaResult{Exists:false}，而不是错误。
func (c *artifactClient) QueryByMD5(ctx context.Context, md5 string) (MetaResult, error) {
	if md5 == "" {
		return MetaResult{}, errors.New("artifact: QueryByMD5 requires md5")
	}
	seq, ch := c.register()
	defer c.unregister(seq)

	req := &filepb.QueryByMD5Request{Md5: md5}
	if err := c.send(seq, protocol.TypeArtifactGetMeta, req); err != nil {
		return MetaResult{}, err
	}
	frame, err := c.waitResponse(ctx, ch)
	if err != nil {
		return MetaResult{}, err
	}
	if frame.Type == protocol.TypeArtifactError {
		return MetaResult{}, decodeError(frame)
	}
	if frame.Type != protocol.TypeArtifactGetMetaResp {
		return MetaResult{}, fmt.Errorf("unexpected frame %s for GetMeta", frame.Type.String())
	}
	resp := &filepb.QueryByMD5Response{}
	if err := proto.Unmarshal(frame.Payload, resp); err != nil {
		return MetaResult{}, fmt.Errorf("decode GetMetaResp: %w", err)
	}
	if resp.GetCode() != 0 && resp.GetCode() != filepb.FileSvcErrorCode_OK {
		return MetaResult{}, fmt.Errorf("filesvc error %s: %s",
			resp.GetCode().String(), resp.GetErrorMessage())
	}
	return MetaResult{
		Exists:     resp.GetExists(),
		Size:       resp.GetSize(),
		ArtifactID: resp.GetArtifactId(),
	}, nil
}

// DownloadChunks 以固定大小分块的方式请求物料，并按顺序把每片写入 w。
// 在收到 IsLast=true 的第一片之后停止；遇到任何错误（包括 Gateway 发出
// 的 ArtifactError 帧）也会立即停止。
//
// 当 md5 与 artifactID 同时设置时，Gateway 把 artifactID 当作主键
// （与 filepb.DownloadRequest 语义一致）。
func (c *artifactClient) DownloadChunks(ctx context.Context, md5, artifactID string, w io.Writer) error {
	if md5 == "" && artifactID == "" {
		return errors.New("artifact: DownloadChunks requires md5 or artifact_id")
	}
	var offset int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		seq, ch := c.register()
		req := &filepb.DownloadRequest{
			ArtifactId: artifactID,
			Md5:        md5,
			Offset:     offset,
			Size:       ChunkSize,
		}
		if err := c.send(seq, protocol.TypeArtifactChunkReq, req); err != nil {
			c.unregister(seq)
			return err
		}
		frame, err := c.waitResponse(ctx, ch)
		c.unregister(seq)
		if err != nil {
			return err
		}
		if frame.Type == protocol.TypeArtifactError {
			return decodeError(frame)
		}
		if frame.Type != protocol.TypeArtifactChunkResp {
			return fmt.Errorf("unexpected frame %s for ChunkReq", frame.Type.String())
		}
		resp := &filepb.DownloadResponse{}
		if err := proto.Unmarshal(frame.Payload, resp); err != nil {
			return fmt.Errorf("decode ChunkResp: %w", err)
		}
		if code := resp.GetCode(); code != 0 && code != filepb.FileSvcErrorCode_OK {
			return fmt.Errorf("filesvc error %s: %s", code.String(), resp.GetErrorMessage())
		}
		data := resp.GetData()
		if len(data) > 0 {
			if _, werr := w.Write(data); werr != nil {
				return fmt.Errorf("write chunk: %w", werr)
			}
			offset += int64(len(data))
		}
		if resp.GetIsLast() {
			return nil
		}
		if len(data) == 0 {
			// 防御性检查：Gateway 必须为每个非末尾分块推进流，否则
			// 我们会陷入无限循环不停请求同一个 offset。
			return errors.New("artifact: empty chunk without is_last=true")
		}
	}
}

// decodeError 把 TypeArtifactError 帧反序列化为描述性的 Go 错误。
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
