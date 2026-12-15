//go:build !linux

package overhead

import (
	"errors"
	"io"
)

// 非 Linux：bpf 程序运行统计不可用（结构化 reason 由 detectBPFStats 组装）。
var enableStatsFn = func() (io.Closer, error) {
	return nil, errors.New("BPF_ENABLE_STATS requires Linux")
}

var readSysctlFn = func() (string, error) {
	return "", errors.New("/proc/sys/kernel/bpf_stats_enabled unavailable on non-Linux")
}
