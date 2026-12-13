package features

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

// DefaultBTFPath 是内核暴露 vmlinux BTF 的默认路径。
const DefaultBTFPath = "/sys/kernel/btf/vmlinux"

// KernelInfo 返回当前节点的内核版本与机器架构。
type KernelInfo func() (release, arch string, err error)

// Prober 执行需要系统调用的 BPF 能力试探测。
type Prober interface {
	ProbeBPF(ctx context.Context) []Check
}

// Detector 组合环境检查（内核信息、BTF、tracefs）与系统调用试探测（Prober）。
type Detector struct {
	Prober  Prober
	Kernel  KernelInfo
	BTFPath string
	// TracefsPath 指定 tracefs 挂载点；为空时自动探测两个标准路径
	//（/sys/kernel/tracing 与 /sys/kernel/debug/tracing）。
	TracefsPath string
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

// checkTracefs 检查 tracefs 挂载与事件目录可用性（与 system-monitor
// probe-ownership.md 的 tracefs 位同口径：两侧结论一致）。
func (d *Detector) checkTracefs() Check {
	candidates := []string{d.TracefsPath}
	if d.TracefsPath == "" {
		candidates = []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"}
	}
	stat := d.StatFile
	if stat == nil {
		stat = os.Stat
	}
	var lastErr error
	for _, base := range candidates {
		if base == "" {
			continue
		}
		info, err := stat(base + "/events")
		switch {
		case err == nil && info.IsDir():
			return Check{Name: CheckTracefs, OK: true,
				Detail: "tracefs mounted at " + base + " (events dir present)"}
		case err != nil:
			lastErr = err
		}
	}
	return Check{Name: CheckTracefs, OK: false,
		Detail: "tracefs not mounted (tried " + strings.Join(candidates, ", ") + "): " + lastErrMessage(lastErr)}
}

func lastErrMessage(err error) string {
	if err == nil {
		return "not found"
	}
	return err.Error()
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
	rep.Checks = append(rep.Checks, d.checkTracefs())
	return rep
}
