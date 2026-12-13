//go:build !linux

package features

import (
	"context"
	"runtime"
)

type unsupportedProber struct{}

func newSystemProber() Prober { return unsupportedProber{} }

func (unsupportedProber) ProbeBPF(context.Context) []Check {
	detail := "unsupported: eBPF requires Linux, current GOOS=" + runtime.GOOS
	return []Check{
		{Name: CheckBPFSyscall, OK: false, Detail: detail},
		{Name: CheckRingbuf, OK: false, Detail: detail},
		{Name: CheckPerfbuf, OK: false, Detail: detail},
		{Name: CheckTracepoint, OK: false, Detail: detail},
		{Name: CheckKprobe, OK: false, Detail: detail},
		{Name: CheckFentry, OK: false, Detail: detail},
	}
}

func unameKernelInfo() (string, string, error) {
	return "non-linux", runtime.GOARCH, nil
}
