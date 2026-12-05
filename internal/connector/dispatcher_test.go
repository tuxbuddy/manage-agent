// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package connector

import (
	"sync/atomic"
	"testing"

	"go.uber.org/zap"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
)

// TestDispatcher_RegisterAndDispatch 验证已注册的处理器会被调用。
func TestDispatcher_RegisterAndDispatch(t *testing.T) {
	d := NewDispatcher(zap.NewNop())
	var hits uint32
	d.Register(protocol.TypeDataSmallResp, func(frame *protocol.Frame) {
		atomic.AddUint32(&hits, 1)
	})
	d.Dispatch(&protocol.Frame{Type: protocol.TypeDataSmallResp})
	if got := atomic.LoadUint32(&hits); got != 1 {
		t.Errorf("handler hits = %d, want 1", got)
	}
}

// TestDispatcher_UnregisteredDropsSilently 对应规范 §"未注册处理器
// 以 DEBUG 日志丢弃"。
func TestDispatcher_UnregisteredDropsSilently(t *testing.T) {
	d := NewDispatcher(zap.NewNop())
	// 不应当 panic。
	d.Dispatch(&protocol.Frame{Type: protocol.TypeTaskPush})
}

// TestDispatcher_DirectionGuard 拒绝那些不知何故出现在入站流上的、
// 仅上行的大数据帧。
func TestDispatcher_DirectionGuard(t *testing.T) {
	d := NewDispatcher(zap.NewNop())
	var hits uint32
	// 即便有人（错误的 gateway）在 agent 端为 0x10 注册了处理器，
	// dispatcher 的方向守卫也必须把帧拦下。
	d.Register(protocol.TypeDataReqNew, func(frame *protocol.Frame) {
		atomic.AddUint32(&hits, 1)
	})
	d.Dispatch(&protocol.Frame{Type: protocol.TypeDataReqNew})
	if hits != 0 {
		t.Errorf("uplink frame reached handler; direction guard bypassed")
	}
}

// TestDispatcher_Unregister 验证处理器移除生效。
func TestDispatcher_Unregister(t *testing.T) {
	d := NewDispatcher(zap.NewNop())
	var hits uint32
	d.Register(protocol.TypeDataSmallResp, func(*protocol.Frame) {
		atomic.AddUint32(&hits, 1)
	})
	d.Unregister(protocol.TypeDataSmallResp)
	d.Dispatch(&protocol.Frame{Type: protocol.TypeDataSmallResp})
	if hits != 0 {
		t.Errorf("handler ran after unregister")
	}
}

// TestDispatcher_RegisterOverwrites 验证后一次 Register 会覆盖前一次。
func TestDispatcher_RegisterOverwrites(t *testing.T) {
	d := NewDispatcher(zap.NewNop())
	var a, b uint32
	d.Register(protocol.TypeDataSmallResp, func(*protocol.Frame) { atomic.AddUint32(&a, 1) })
	d.Register(protocol.TypeDataSmallResp, func(*protocol.Frame) { atomic.AddUint32(&b, 1) })
	d.Dispatch(&protocol.Frame{Type: protocol.TypeDataSmallResp})
	if a != 0 || b != 1 {
		t.Errorf("latest handler did not win: a=%d b=%d", a, b)
	}
}
