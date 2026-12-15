//go:build linux

package kernel

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// ReadTimexState 调 adjtimex(2) 读取内核时钟状态（modes=0 纯读；无外部
// 命令依赖）。失败（如容器缺 SYS_TIME、内核不支持）原样返回错误——上层
// 包装为结构化 unsupported，不伪造 0。
func ReadTimexState() (TimexState, error) {
	var tx unix.Timex // Modes 留 0：只读，不修改内核时钟参数
	if _, err := unix.Adjtimex(&tx); err != nil {
		return TimexState{}, fmt.Errorf("adjtimex: %w", err)
	}
	return TimexState{
		Offset:   tx.Offset,
		Freq:     tx.Freq,
		Maxerror: tx.Maxerror,
		Esterror: tx.Esterror,
		Status:   tx.Status,
		Tick:     tx.Tick,
		Jitter:   tx.Jitter,
	}, nil
}
