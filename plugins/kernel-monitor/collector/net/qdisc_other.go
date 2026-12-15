//go:build !linux

package net

import "fmt"

// ReadQdiscStats 在非 Linux 平台显式 unsupported（qdisc 统计只能经
// rtnetlink 读取；绝不伪造 0）。
func ReadQdiscStats() ([]QdiscStats, error) {
	return nil, fmt.Errorf("qdisc unsupported: rtnetlink RTM_GETQDISC requires linux")
}
