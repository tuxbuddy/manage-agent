//go:build !linux

package profile

import "errors"

// errNotLinux 是非 Linux 平台的明确降级原因（绝不伪造采样数据）。
var errNotLinux = errors.New("perf_event sampling requires Linux (unsupported on this platform)")

// newPerfSampler 非 Linux 平台桩：恒返回错误（cgroup 过滤同样不可用）。
func newPerfSampler(freq, pid int, cgroup string) (StackSink, error) {
	return nil, errNotLinux
}
