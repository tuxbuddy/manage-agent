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
	// 每个用例给出每个探针（按 DefaultRequirements 顺序）的期望决策。
	cases := []struct {
		name      string
		mutate    func([]Check) []Check
		btfOK     bool
		wantEn    []bool
		wantTr    []Transport
		wantSub   string
		wantProbe []string // 为空时只校验 wantEn/wantTr 下标语义
	}{
		{
			name:   "modern kernel: ringbuf for event probes, none for aggregation-only",
			mutate: func(c []Check) []Check { return c }, btfOK: true,
			wantEn: []bool{true, true, true, true},
			wantTr: []Transport{"", TransportRingbuf, "", TransportRingbuf},
		},
		{
			name: "kernel without ringbuf disables only the event probes",
			mutate: func(c []Check) []Check {
				c[1].OK = false
				c[1].Detail = "unsupported by this kernel (invalid argument)"
				return c
			},
			btfOK:     true,
			wantEn:    []bool{true, false, true, false},
			wantTr:    []Transport{"", "", "", ""},
			wantSub:   "no usable event transport",
			wantProbe: []string{"blockio_latency", "oom_events"},
		},
		{
			name:   "missing BTF disables only the CO-RE probe",
			mutate: func(c []Check) []Check { return c }, btfOK: false,
			wantEn:    []bool{true, true, false, true},
			wantTr:    []Transport{"", TransportRingbuf, "", TransportRingbuf},
			wantSub:   CheckBTF,
			wantProbe: []string{"tcp_retrans"},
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
			btfOK:   true,
			wantEn:  []bool{false, false, false, false},
			wantSub: "seccomp",
		},
		{
			name: "tracepoint verifier/permission failure disables probes",
			mutate: func(c []Check) []Check {
				c[3].OK = false
				c[3].Detail = "permission denied (verifier rejected program or locked down by LSM/seccomp)"
				return c
			},
			btfOK:   true,
			wantEn:  []bool{false, false, false, false},
			wantSub: CheckTracepoint,
		},
		{
			name: "both ringbuf and perfbuf unavailable disables only event probes",
			mutate: func(c []Check) []Check {
				c[1].OK = false
				c[2].OK = false
				return c
			},
			btfOK:     true,
			wantEn:    []bool{true, false, true, false},
			wantTr:    []Transport{"", "", "", ""},
			wantSub:   "no usable event transport",
			wantProbe: []string{"blockio_latency", "oom_events"},
		},
	}
	probes := []string{"sched_runqlat", "blockio_latency", "tcp_retrans", "oom_events"}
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
			for i, d := range decisions {
				if d.Probe != probes[i] {
					t.Fatalf("decision order mismatch: %s != %s", d.Probe, probes[i])
				}
				if d.Enabled != tc.wantEn[i] {
					t.Fatalf("probe %s Enabled = %v, want %v (reason=%s)", d.Probe, d.Enabled, tc.wantEn[i], d.Reason)
				}
				if tc.wantEn[i] {
					if d.Quality != QualityValid || d.Transport != tc.wantTr[i] || d.Reason != "" {
						t.Fatalf("unexpected enabled decision: %+v", d)
					}
				} else {
					if d.Quality != QualityUnsupported || d.Transport != "" {
						t.Fatalf("unexpected disabled decision: %+v", d)
					}
					if tc.wantProbe != nil {
						found := false
						for _, p := range tc.wantProbe {
							if p == d.Probe {
								found = true
							}
						}
						if !found {
							t.Fatalf("probe %s 不应被禁用：%+v", d.Probe, d)
						}
					}
					if tc.wantSub != "" && !strings.Contains(d.Reason, tc.wantSub) {
						t.Fatalf("probe %s reason %q 缺少 %q", d.Probe, d.Reason, tc.wantSub)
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
