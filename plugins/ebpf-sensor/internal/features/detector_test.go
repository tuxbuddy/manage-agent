package features

import (
	"context"
	"errors"
	"io/fs"
	"runtime"
	"strings"
	"testing"
	"time"
)

type fakeFileInfo struct{ size int64 }

func (f fakeFileInfo) Name() string       { return "vmlinux" }
func (f fakeFileInfo) Size() int64        { return f.size }
func (f fakeFileInfo) Mode() fs.FileMode  { return 0o444 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

type stubProber struct{ checks []Check }

func (s stubProber) ProbeBPF(context.Context) []Check { return s.checks }

func fullBPFChecks() []Check {
	return []Check{
		{Name: CheckBPFSyscall, OK: true, Detail: "ok"},
		{Name: CheckRingbuf, OK: true, Detail: "ok"},
		{Name: CheckPerfbuf, OK: true, Detail: "ok"},
		{Name: CheckTracepoint, OK: true, Detail: "ok"},
		{Name: CheckKprobe, OK: true, Detail: "ok"},
	}
}

func TestDetector_BTFVariants(t *testing.T) {
	cases := []struct {
		name    string
		statErr error
		size    int64
		wantOK  bool
		wantSub string
	}{
		{"btf present", nil, 4096, true, "4096 bytes"},
		{"btf missing", fs.ErrNotExist, 0, false, "CO-RE relocation unavailable"},
		{"btf empty (kernel without CONFIG_DEBUG_INFO_BTF)", nil, 0, false, "CONFIG_DEBUG_INFO_BTF"},
		{"btf permission/IO error", errors.New("io error"), 0, false, "io error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &Detector{
				Prober:  stubProber{checks: fullBPFChecks()},
				Kernel:  func() (string, string, error) { return "5.4.0-test", "x86_64", nil },
				BTFPath: "/fake/btf/vmlinux",
				StatFile: func(string) (fs.FileInfo, error) {
					if tc.statErr != nil {
						if errors.Is(tc.statErr, fs.ErrNotExist) {
							return nil, &fs.PathError{Op: "stat", Path: "/fake/btf/vmlinux", Err: fs.ErrNotExist}
						}
						return nil, tc.statErr
					}
					return fakeFileInfo{size: tc.size}, nil
				},
			}
			rep := d.Detect(context.Background())
			if rep.KernelRelease != "5.4.0-test" || rep.Arch != "x86_64" {
				t.Fatalf("unexpected kernel info: %+v", rep)
			}
			if got := rep.Supports(CheckBTF); got != tc.wantOK {
				t.Fatalf("Supports(BTF) = %v, want %v (%+v)", got, tc.wantOK, rep.Checks[0])
			}
			if !strings.Contains(rep.Reason(CheckBTF), tc.wantSub) {
				t.Fatalf("Reason(BTF) = %q, want substring %q", rep.Reason(CheckBTF), tc.wantSub)
			}
		})
	}
}

func TestPlan_DegradationAndFallback(t *testing.T) {
	reqs := DefaultRequirements()
	cases := []struct {
		name          string
		mutate        func([]Check) []Check
		btfOK         bool
		wantEnabled   bool
		wantTransport Transport
		wantReasonSub string
	}{
		{
			name:   "modern kernel uses ringbuf",
			mutate: func(c []Check) []Check { return c }, btfOK: true,
			wantEnabled: true, wantTransport: TransportRingbuf,
		},
		{
			name: "kernel 5.4 without ringbuf falls back to perfbuf",
			mutate: func(c []Check) []Check {
				c[1].OK = false
				c[1].Detail = "unsupported by this kernel (invalid argument)"
				return c
			},
			btfOK: true, wantEnabled: true, wantTransport: TransportPerfbuf,
		},
		{
			name: "seccomp blocks bpf syscall disables all probes with reason",
			mutate: func(c []Check) []Check {
				for i := range c {
					c[i].OK = false
				}
				c[0].Detail = "operation not permitted (missing CAP_BPF/CAP_PERFMON/CAP_SYS_ADMIN or blocked by seccomp/LSM)"
				return c
			},
			btfOK: true, wantEnabled: false, wantReasonSub: "seccomp",
		},
		{
			name: "tracepoint verifier/permission failure disables probes",
			mutate: func(c []Check) []Check {
				c[3].OK = false
				c[3].Detail = "permission denied (verifier rejected program or locked down by LSM/seccomp)"
				return c
			},
			btfOK: true, wantEnabled: false, wantReasonSub: CheckTracepoint,
		},
		{
			name: "both ringbuf and perfbuf unavailable disables probes",
			mutate: func(c []Check) []Check {
				c[1].OK = false
				c[2].OK = false
				return c
			},
			btfOK: true, wantEnabled: false, wantReasonSub: "no usable event transport",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := Report{Checks: tc.mutate(fullBPFChecks())}
			if tc.btfOK {
				rep.Checks = append([]Check{{Name: CheckBTF, OK: true, Detail: "btf present"}}, rep.Checks...)
			}
			decisions := Plan(reqs, rep)
			if len(decisions) != len(reqs) {
				t.Fatalf("decisions len = %d, want %d", len(decisions), len(reqs))
			}
			for _, d := range decisions {
				if d.Enabled != tc.wantEnabled {
					t.Fatalf("probe %s Enabled = %v, want %v (reason=%s)", d.Probe, d.Enabled, tc.wantEnabled, d.Reason)
				}
				if tc.wantEnabled {
					if d.Quality != QualityValid || d.Transport != tc.wantTransport || d.Reason != "" {
						t.Fatalf("unexpected enabled decision: %+v", d)
					}
				} else {
					if d.Quality != QualityUnsupported || d.Transport != "" {
						t.Fatalf("unexpected disabled decision: %+v", d)
					}
					if !strings.Contains(d.Reason, tc.wantReasonSub) {
						t.Fatalf("probe %s Reason = %q, want substring %q", d.Probe, d.Reason, tc.wantReasonSub)
					}
				}
			}
		})
	}
}

func TestPlan_COReProbeRequiresBTF(t *testing.T) {
	rep := Report{Checks: append([]Check{{Name: CheckBTF, OK: false, Detail: "vmlinux BTF missing"}}, fullBPFChecks()...)}
	reqs := []ProbeRequirement{
		{Name: "core_tcp_sock", NeedsBTF: true, NeedsProg: CheckKprobe, Transports: []Transport{TransportRingbuf}},
	}
	d := Plan(reqs, rep)[0]
	if d.Enabled || d.Quality != QualityUnsupported || !strings.Contains(d.Reason, "vmlinux BTF missing") {
		t.Fatalf("CO-RE probe without BTF must be unsupported with reason, got %+v", d)
	}
}

func TestPlan_UnexecutedCheckIsNotTreatedAsSupported(t *testing.T) {
	rep := Report{Checks: []Check{{Name: CheckBTF, OK: true, Detail: "present"}}}
	d := Plan(DefaultRequirements(), rep)[0]
	if d.Enabled || !strings.Contains(d.Reason, "capability check not executed") {
		t.Fatalf("missing checks must fail closed, got %+v", d)
	}
}

func TestDetector_RealProberSmoke(t *testing.T) {
	// 真实探测冒烟：macOS 与无特权 Linux CI 容器均应返回结构化 unsupported 报告而非 panic。
	d := NewDetector()
	d.BTFPath = t.TempDir() + "/nonexistent-btf"
	rep := d.Detect(context.Background())
	if len(rep.Checks) != 6 {
		t.Fatalf("expected 6 checks (btf + 5 bpf checks), got %d: %+v", len(rep.Checks), rep.Checks)
	}
	if runtime.GOOS != "linux" && rep.Supports(CheckBPFSyscall) {
		t.Fatalf("non-Linux must not report bpf_syscall supported")
	}
	for _, dec := range Plan(DefaultRequirements(), rep) {
		if dec.Enabled && !rep.Supports(CheckBPFSyscall) {
			t.Fatalf("probe enabled without bpf_syscall: %+v", dec)
		}
	}
}
