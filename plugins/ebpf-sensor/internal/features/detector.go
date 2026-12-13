package features

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// DefaultBTFPath 是内核暴露 vmlinux BTF 的默认路径。
const DefaultBTFPath = "/sys/kernel/btf/vmlinux"

// KernelInfo 返回当前节点的内核版本与机器架构。
type KernelInfo func() (release, arch string, err error)

// Prober 执行需要系统调用的 BPF 能力试探测。
type Prober interface {
	ProbeBPF(ctx context.Context) []Check
}

// Detector 组合环境检查（内核信息、BTF）与系统调用试探测（Prober）。
type Detector struct {
	Prober  Prober
	Kernel  KernelInfo
	BTFPath string
	// StatFile 可注入以便单测模拟 BTF 缺失/为空；默认使用 os.Stat。
	StatFile func(name string) (os.FileInfo, error)
}

// NewDetector 构造使用真实系统探测的 Detector。
func NewDetector() *Detector {
	return &Detector{
		Prober:   newSystemProber(),
		Kernel:   unameKernelInfo,
		BTFPath:  DefaultBTFPath,
		StatFile: os.Stat,
	}
}

func (d *Detector) checkBTF() Check {
	path := d.BTFPath
	if path == "" {
		path = DefaultBTFPath
	}
	stat := d.StatFile
	if stat == nil {
		stat = os.Stat
	}
	info, err := stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return Check{Name: CheckBTF, OK: false, Detail: path + " not found; CO-RE relocation unavailable"}
	case err != nil:
		return Check{Name: CheckBTF, OK: false, Detail: fmt.Sprintf("stat %s failed: %v", path, err)}
	case info.IsDir() || info.Size() == 0:
		return Check{Name: CheckBTF, OK: false, Detail: path + " is empty or not a regular BTF blob; kernel may be built without CONFIG_DEBUG_INFO_BTF"}
	default:
		return Check{Name: CheckBTF, OK: true, Detail: fmt.Sprintf("%s present (%d bytes)", path, info.Size())}
	}
}

// Detect 执行完整能力探测并返回结构化报告。
// 即使内核不支持 eBPF，Detect 也正常返回报告（通过 Check.OK=false 表达），不返回致命错误。
func (d *Detector) Detect(ctx context.Context) Report {
	rep := Report{}
	kernelFn := d.Kernel
	if kernelFn == nil {
		kernelFn = unameKernelInfo
	}
	if release, arch, err := kernelFn(); err == nil {
		rep.KernelRelease = release
		rep.Arch = arch
	}
	if d.BTFPath != "" {
		rep.BTFPath = d.BTFPath
	} else {
		rep.BTFPath = DefaultBTFPath
	}
	rep.Checks = append(rep.Checks, d.checkBTF())
	if d.Prober != nil {
		rep.Checks = append(rep.Checks, d.Prober.ProbeBPF(ctx)...)
	}
	return rep
}
