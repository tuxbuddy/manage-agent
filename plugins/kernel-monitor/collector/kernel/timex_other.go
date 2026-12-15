//go:build !linux

package kernel

import "fmt"

// ReadTimexState 在非 Linux 平台显式 unsupported（adjtimex(2) 只在 Linux
// 提供 x/sys 封装；绝不伪造 0）。
func ReadTimexState() (TimexState, error) {
	return TimexState{}, fmt.Errorf("adjtimex(2) requires linux")
}
