//go:build linux

package features

import (
	"context"
	"errors"
	"fmt"
	"unsafe"

	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

type bpfAttrMapCreate struct {
	MapType    uint32
	KeySize    uint32
	ValueSize  uint32
	MaxEntries uint32
	MapFlags   uint32
}

type bpfInsn struct {
	Code uint8
	Regs uint8
	Off  int16
	Imm  int32
}

type bpfAttrProgLoad struct {
	ProgType           uint32
	InsnCount          uint32
	Insns              uint64
	License            uint64
	LogLevel           uint32
	LogSize            uint32
	LogBuf             uint64
	KernVersion        uint32
	ProgFlags          uint32
	ProgName           [16]byte
	ProgIfIndex        uint32
	ExpectedAttachType uint32
	// attach_btf_id / attach_prog_fd 联合（内核 5.5+）。
	AttachBtfID uint32
}

func bpfSyscall(cmd uintptr, attr unsafe.Pointer, size uintptr) (uintptr, error) {
	r1, _, errno := unix.Syscall(unix.SYS_BPF, cmd, uintptr(attr), size)
	if errno != 0 {
		return r1, errno
	}
	return r1, nil
}

func tryMapCreate(mapType, keySize, valSize, maxEntries uint32) error {
	attr := bpfAttrMapCreate{
		MapType:    mapType,
		KeySize:    keySize,
		ValueSize:  valSize,
		MaxEntries: maxEntries,
	}
	fd, err := bpfSyscall(unix.BPF_MAP_CREATE, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	if err != nil {
		return err
	}
	_ = unix.Close(int(fd))
	return nil
}

func tryProgLoad(progType uint32) error {
	// 最小合法程序：r0 = 0; exit（两个槽位 dst/src 均为 0，与大小端无关）。
	insns := []bpfInsn{
		{Code: 0xb7, Imm: 0}, // BPF_MOV64_IMM(BPF_REG_0, 0)
		{Code: 0x95},         // BPF_EXIT
	}
	license := []byte("GPL\x00")
	attr := bpfAttrProgLoad{
		ProgType:  progType,
		InsnCount: uint32(len(insns)),
		Insns:     uint64(uintptr(unsafe.Pointer(&insns[0]))),
		License:   uint64(uintptr(unsafe.Pointer(&license[0]))),
		LogLevel:  0,
	}
	fd, err := bpfSyscall(unix.BPF_PROG_LOAD, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	if err != nil {
		return err
	}
	_ = unix.Close(int(fd))
	return nil
}

// fentryCandidates 是 fentry 试加载的内核函数候选（任一存在于 vmlinux BTF
// 即可解析 attach_btf_id）；均为常年稳定编译进内核的符号。
var fentryCandidates = []string{"mutex_lock", "vfs_read", "finish_task_switch"}

// tryFentryLoad 试加载最小 BPF_PROG_TYPE_TRACING（fentry）程序：
// 需要内核 BTF（解析 attach_btf_id）且内核 ≥5.5，与共享特性位表的
// fentry 定义（BTF 可用且内核 ≥5.5，试加载 BPF_PROG_TYPE_TRACING）一致。
func tryFentryLoad() error {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return fmt.Errorf("load kernel BTF: %w", err)
	}
	var attachID uint32
	found := false
	for _, name := range fentryCandidates {
		fn := &btf.Func{}
		if err := spec.TypeByName(name, &fn); err != nil {
			continue
		}
		id, err := spec.TypeID(fn)
		if err != nil {
			continue
		}
		attachID = uint32(id)
		found = true
		break
	}
	if !found {
		return errors.New("no candidate kernel function found in vmlinux BTF")
	}

	insns := []bpfInsn{
		{Code: 0xb7, Imm: 0}, // BPF_MOV64_IMM(BPF_REG_0, 0)
		{Code: 0x95},         // BPF_EXIT
	}
	license := []byte("GPL\x00")
	attr := bpfAttrProgLoad{
		ProgType:           unix.BPF_PROG_TYPE_TRACING,
		InsnCount:          uint32(len(insns)),
		Insns:              uint64(uintptr(unsafe.Pointer(&insns[0]))),
		License:            uint64(uintptr(unsafe.Pointer(&license[0]))),
		ExpectedAttachType: unix.BPF_TRACE_FENTRY,
		AttachBtfID:        attachID,
	}
	fd, err := bpfSyscall(unix.BPF_PROG_LOAD, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	if err != nil {
		return err
	}
	_ = unix.Close(int(fd))
	return nil
}

// classifyBPFError 将 errno 翻译为可诊断的原因，区分 seccomp/权限、配置缺失与内核不支持。
func classifyBPFError(err error) string {
	switch {
	case errors.Is(err, unix.EPERM):
		return "operation not permitted (missing CAP_BPF/CAP_PERFMON/CAP_SYS_ADMIN or blocked by seccomp/LSM)"
	case errors.Is(err, unix.EACCES):
		return "permission denied (verifier rejected program or locked down by LSM/seccomp)"
	case errors.Is(err, unix.ENOSYS):
		return "bpf(2) syscall not implemented (kernel built without CONFIG_BPF_SYSCALL)"
	case errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENODEV):
		return fmt.Sprintf("unsupported by this kernel (%v)", err)
	default:
		return err.Error()
	}
}

type systemProber struct{}

func newSystemProber() Prober { return systemProber{} }

func (systemProber) ProbeBPF(ctx context.Context) []Check {
	var checks []Check
	add := func(name string, err error, okDetail string) {
		if err == nil {
			checks = append(checks, Check{Name: name, OK: true, Detail: okDetail})
			return
		}
		checks = append(checks, Check{Name: name, OK: false, Detail: classifyBPFError(err)})
	}

	err := tryMapCreate(unix.BPF_MAP_TYPE_ARRAY, 4, 8, 1)
	add(CheckBPFSyscall, err, "bpf(2) reachable and BPF_MAP_TYPE_ARRAY creation succeeded")
	if err != nil {
		// 基础 bpf() 不可用（seccomp/权限/无 CONFIG_BPF_SYSCALL）时，其余试加载必然失败，
		// 仍记录各项未执行原因，避免误报为「内核不支持某种 map」。
		for _, name := range []string{CheckRingbuf, CheckPerfbuf, CheckTracepoint, CheckKprobe, CheckFentry} {
			checks = append(checks, Check{Name: name, OK: false, Detail: "skipped: " + CheckBPFSyscall + " unavailable"})
		}
		return checks
	}

	if ctx.Err() != nil {
		return checks
	}
	// RINGBUF max_entries 必须是页大小的 2 的幂倍数。
	add(CheckRingbuf, tryMapCreate(unix.BPF_MAP_TYPE_RINGBUF, 0, 0, 4096), "BPF_MAP_TYPE_RINGBUF supported")
	add(CheckPerfbuf, tryMapCreate(unix.BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 1), "BPF_MAP_TYPE_PERF_EVENT_ARRAY supported")
	add(CheckTracepoint, tryProgLoad(unix.BPF_PROG_TYPE_TRACEPOINT), "minimal BPF_PROG_TYPE_TRACEPOINT passed verifier")
	add(CheckKprobe, tryProgLoad(unix.BPF_PROG_TYPE_KPROBE), "minimal BPF_PROG_TYPE_KPROBE passed verifier")
	// fentry：与共享特性位表同口径（BTF 可用且内核 ≥5.5，试加载 TRACING/fentry）。
	add(CheckFentry, tryFentryLoad(), "minimal BPF_PROG_TYPE_TRACING (fentry) passed verifier")
	return checks
}

func unameKernelInfo() (string, string, error) {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return "", "", err
	}
	return bytesToString(uts.Release[:]), bytesToString(uts.Machine[:]), nil
}

func bytesToString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
