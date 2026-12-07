// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package data

import "gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"

// TestDispatchDownlink 把按帧类型分发的下行处理器暴露给外部测试包
// （例如 /test/e2e 下的 e2e 测试夹具）的调用方。它不是生产 API 的一部分；
// 任何非测试的调用方都会沿着未注册处理器的路径让帧被静默丢弃。
//
// 故意保持最小化——生产代码路径是
// RegisterHandlers(dispatcher) → Dispatcher.Dispatch(frame)。
func TestDispatchDownlink(r *LargeReporter, frame *protocol.Frame) {
	if r == nil || frame == nil {
		return
	}
	switch frame.Type {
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
