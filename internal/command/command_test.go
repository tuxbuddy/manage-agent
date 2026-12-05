// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package command

import (
	"errors"
	"sync"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
)

// fakeFW 是一个内存 FrameWriter，按发送顺序记录帧。所有 handler 测试共用。
type fakeFW struct {
	mu     sync.Mutex
	frames []*protocol.Frame
	err    error // 若非 nil，SendFrame 直接返回该 err，并仍记录调用计数
	calls  int
}

func (f *fakeFW) SendFrame(frame *protocol.Frame) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return f.err
	}
	f.frames = append(f.frames, frame)
	return nil
}

func (f *fakeFW) lastFrame() *protocol.Frame {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.frames) == 0 {
		return nil
	}
	return f.frames[len(f.frames)-1]
}

var errFake = errors.New("fake frame writer error")
