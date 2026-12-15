//go:build !linux

package kernel

import "fmt"

// fetchDelayacctSamples 在非 Linux 平台显式 unsupported（taskstats 是 Linux
// generic netlink 能力；绝不伪造 0）。
func fetchDelayacctSamples(procRoot string, maxTasks int) ([]TaskDelaySample, error) {
	return nil, fmt.Errorf("taskstats netlink requires linux")
}
