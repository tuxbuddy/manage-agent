//go:build linux

package overhead

import (
	"io"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// enableStatsFn 尝试通过 BPF_ENABLE_STATS 启用 bpf 程序运行统计
// （内核 ≥5.8；返回的 fd 关闭即停止统计）。测试可替换。
var enableStatsFn = func() (io.Closer, error) {
	return ebpf.EnableStats(unix.BPF_STATS_RUN_TIME)
}

// readSysctlFn 读取 /proc/sys/kernel/bpf_stats_enabled。
var readSysctlFn = func() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/bpf_stats_enabled")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}
