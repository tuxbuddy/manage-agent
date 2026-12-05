// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package connector

import (
	"context"
	"io"
	"sync"

	"go.uber.org/zap"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
)

// FrameHandler 处理单个入站帧。它必须快速返回；阻塞型处理器会拖死
// 连接器的读取循环。对于耗时操作，应将帧交给 goroutine / channel
// 后立即返回。
type FrameHandler func(frame *protocol.Frame)

// Dispatcher 按 FrameType 把入站帧路由到已注册的处理器。
//
// 并发性：
//   - Register/Unregister 可在任意 goroutine 中调用。
//   - Dispatch 在连接器的读循环 goroutine 中运行，因此不同帧类型的
//     处理器之间通过 Dispatcher 不会并发执行——需要并行的调用方
//     必须在自己的处理器内部派生 goroutine。
type Dispatcher struct {
	mu       sync.RWMutex
	handlers map[protocol.FrameType]FrameHandler
	log      *zap.Logger
}

// NewDispatcher 构造一个空的调度器。
func NewDispatcher(log *zap.Logger) *Dispatcher {
	return &Dispatcher{
		handlers: make(map[protocol.FrameType]FrameHandler),
		log:      log,
	}
}

// Register 为给定帧类型安装一个处理器。后续注册会覆盖之前的注册——
// 需要处理器链的调用方应在注册前显式组合好。
func (d *Dispatcher) Register(ft protocol.FrameType, h FrameHandler) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.handlers[ft] = h
}

// Unregister 在已注册时移除给定帧类型的处理器。
func (d *Dispatcher) Unregister(ft protocol.FrameType) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.handlers, ft)
}

// Dispatch 查找 frame.Type 对应的处理器并执行它。在查找之前会强制执行
// 方向不变量：
//   - 仅上行的大数据帧（0x10 DATA_REQ_NEW、0x13 DATA_UPLOAD_FRAG）
//     不应出现在 agent 的入站流上；遇到时会以 WARN 丢弃。
//   - 没有已注册处理器的帧以 DEBUG（而非 WARN）丢弃，因为
//     task-manager / heartbeat 链路使用各自的同步请求-响应，从不
//     经过 Dispatcher。
func (d *Dispatcher) Dispatch(frame *protocol.Frame) {
	if frame == nil {
		return
	}
	if frame.Type.IsLargeDataUplink() {
		d.log.Warn("direction violation: uplink-only large-data frame received from gateway",
			zap.String("type", frame.Type.String()),
			zap.Uint32("seq", frame.SeqID))
		return
	}

	d.mu.RLock()
	h := d.handlers[frame.Type]
	d.mu.RUnlock()
	if h == nil {
		d.log.Debug("no handler for frame type, dropping",
			zap.String("type", frame.Type.String()),
			zap.Uint32("seq", frame.SeqID))
		return
	}
	h(frame)
}

// ReadLoop 通过 c.ReadFrame 持续读取帧并逐个分发。
// 在 ctx 完成、连接关闭（io.EOF）或观察到不可恢复的解码错误时退出。
//
// ReadLoop 不会被 Connector.Connect 自动启动；调用方（通常是
// cmd/ocm-agent/main.go）应在注册完所有处理器之后再启动它，
// 以避免任何早期到达的帧被漏处理。
func (d *Dispatcher) ReadLoop(ctx context.Context, c *Connector) {
	defer c.TriggerReconnect("read_loop_exit")

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		frame, err := c.ReadFrame()
		if err != nil {
			if err == io.EOF {
				d.log.Debug("connector read loop: EOF")
				return
			}
			d.log.Debug("connector read loop: read error", zap.Error(err))
			return
		}
		d.Dispatch(frame)
	}
}
