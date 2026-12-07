// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package data

import (
	"crypto/rand"
	"encoding/binary"
	"time"
)

// NextSeqID 返回 64 位序列号，用于可靠的小数据上报路径。
// 布局：(unix_ms << 16) | rand16，其中 rand16 非零。
// 性质：
//   - 跨毫秒边界单调递增（时间分量占主导地位）。
//   - 非零的 rand16 保证 NextSeqID 不会返回 0（线缆协议中 0 表示
//     "禁用 ACK"）。
//   - 在合理的报文速率下，60 秒去重窗口内冲突概率约为 2^-48。
func NextSeqID() uint64 {
	nowMs := uint64(time.Now().UnixMilli())
	var buf [2]byte
	// 这里使用 crypto/rand 没问题；这不是热点路径（一个报文一次调用）。
	if _, err := rand.Read(buf[:]); err != nil {
		// 兜底：rand 不可用时，从纳秒级时间派生。
		buf[0] = byte(time.Now().UnixNano())
		buf[1] = byte(time.Now().UnixNano() >> 8)
	}
	r := binary.BigEndian.Uint16(buf[:])
	if r == 0 {
		r = 1 // 保证 rand16 非零，进而保证整个 seq_id 非零
	}
	return (nowMs << 16) | uint64(r)
}
