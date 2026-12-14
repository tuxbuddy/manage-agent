package features

import (
	"context"
	"errors"
	"io/fs"
	"os"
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

// assertCheckPresent 断言报告中存在指定检查项。
func assertCheckPresent(t *testing.T, rep Report, name string) {
	t.Helper()
	for _, c := range rep.Checks {
		if c.Name == name {
			return
		}
	}
	t.Fatalf("check %q missing from report: %+v", name, rep.Checks)
}

func TestSharedFeatureNameMapping(t *testing.T) {
	// 与共享特性位表（probe-ownership.md）逐项对齐；btf → btf_core 为显式映射。
	cases := map[string]string{
		CheckBPFSyscall: "bpf_syscall",
		CheckBTF:        "btf_core",
		CheckTracepoint: "tracepoint",
		CheckKprobe:     "kprobe",
		CheckRingbuf:    "ringbuf",
		CheckPerfbuf:    "perfbuf",
		CheckFentry:     "fentry",
		CheckTracefs:    "tracefs",
	}
	for check, shared := range cases {
		if got := SharedFeatureName(check); got != shared {
			t.Fatalf("SharedFeatureName(%q) = %q, want %q", check, got, shared)
		}
	}
	if got := SharedFeatureChecks(); len(got) != 8 {
		t.Fatalf("共享特性位表应含 8 项，got %d", len(got))
	}
}

func TestCheckTracefs(t *testing.T) {
	// 注入 StatFile：events 目录存在 → OK 且写明挂载点。
	mounted := &Detector{
		StatFile: func(name string) (fs.FileInfo, error) {
			if name == "/sys/kernel/tracing/events" {
				return fakeFileInfo{size: 4096}, nil
			}
			return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
		},
	}
	// fakeFileInfo.IsDir() 恒 false，需要目录语义：这里用自定义 fileInfo。
	dirInfo := &dirFileInfo{}
	mounted.StatFile = func(name string) (os.FileInfo, error) {
		if name == "/sys/kernel/tracing/events" {
			return dirInfo, nil
		}
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	c := mounted.checkTracefs()
	if !c.OK || !strings.Contains(c.Detail, "/sys/kernel/tracing") {
		t.Fatalf("挂载时 tracefs 应 OK 并写明路径: %+v", c)
	}

	missing := &Detector{
		StatFile: func(name string) (os.FileInfo, error) {
			return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
		},
	}
	c = missing.checkTracefs()
	if c.OK || !strings.Contains(c.Detail, "not mounted") {
		t.Fatalf("未挂载时应如实 false: %+v", c)
	}

	// 显式指定挂载点时只探测该路径。
	custom := &Detector{
		TracefsPath: "/mnt/tracing",
		StatFile: func(name string) (os.FileInfo, error) {
			if name == "/mnt/tracing/events" {
				return dirInfo, nil
			}
			return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
		},
	}
	if c := custom.checkTracefs(); !c.OK || !strings.Contains(c.Detail, "/mnt/tracing") {
		t.Fatalf("自定义挂载点应生效: %+v", c)
	}
}

// dirFileInfo 满足 IsDir()==true 的最小 FileInfo。
type dirFileInfo struct{}

func (dirFileInfo) Name() string       { return "events" }
func (dirFileInfo) Size() int64        { return 4096 }
func (dirFileInfo) Mode() fs.FileMode  { return fs.ModeDir | 0o555 }
func (dirFileInfo) ModTime() time.Time { return time.Time{} }
func (dirFileInfo) IsDir() bool        { return true }
func (dirFileInfo) Sys() any           { return nil }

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
			wantEn: []bool{true, true, true, true, true, true, true, true, true, true, true},
			wantTr: []Transport{"", TransportRingbuf, "", TransportRingbuf, "", "", "", "", "", TransportRingbuf, TransportRingbuf},
		},
		{
			name: "kernel without ringbuf disables only the event probes",
			mutate: func(c []Check) []Check {
				c[1].OK = false
				c[1].Detail = "unsupported by this kernel (invalid argument)"
				return c
			},
			btfOK:     true,
			wantEn:    []bool{true, false, true, false, true, true, true, true, true, false, false},
			wantTr:    []Transport{"", "", "", "", "", "", "", "", "", "", ""},
			wantSub:   "no usable event transport",
			wantProbe: []string{"blockio_latency", "oom_events", "fs_ext4", "kernel_anomaly"},
		},
		{
			name:   "missing BTF disables only the CO-RE probe",
			mutate: func(c []Check) []Check { return c }, btfOK: false,
			wantEn:    []bool{true, true, false, true, true, true, true, true, true, true, true},
			wantTr:    []Transport{"", TransportRingbuf, "", TransportRingbuf, "", "", "", "", "", TransportRingbuf, TransportRingbuf},
			wantSub:   CheckBTF,
			wantProbe: []string{"tcp_retrans"},
		},
		{
			name: "seccomp blocks bpf syscall disables all BPF probes with reason",
			mutate: func(c []Check) []Check {
				for i := range c {
					c[i].OK = false
				}
				c[0].Detail = "operation not permitted (missing CAP_BPF/CAP_PERFMON/CAP_SYS_ADMIN or blocked by seccomp/LSM)"
				return c
			},
			btfOK:   true,
			wantEn:  []bool{false, false, false, false, false, false, false, false, true, false, false},
			wantTr:  []Transport{"", "", "", "", "", "", "", "", "", "", ""},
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
			wantEn:  []bool{false, false, false, false, false, false, false, false, true, false, false},
			wantTr:  []Transport{"", "", "", "", "", "", "", "", "", "", ""},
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
			wantEn:    []bool{true, false, true, false, true, true, true, true, true, false, false},
			wantTr:    []Transport{"", "", "", "", "", "", "", "", "", "", ""},
			wantSub:   "no usable event transport",
			wantProbe: []string{"blockio_latency", "oom_events", "fs_ext4", "kernel_anomaly"},
		},
	}
	probes := []string{"sched_runqlat", "blockio_latency", "tcp_retrans", "oom_events", "reclaim_skbdrop", "vfs_pagefault", "irq_wakeup", "offcpu", "profile_oncpu", "fs_ext4", "kernel_anomaly"}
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
					// perf_event 直挂探针恒可用，但必须带豁免口径标注；
					// 其余启用决策不带 reason。
					wantReason := ""
					if d.Probe == "profile_oncpu" {
						wantReason = PerfEventExemptNote
					}
					if d.Quality != QualityValid || d.Transport != tc.wantTr[i] || d.Reason != wantReason {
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
	if len(rep.Checks) != 8 {
		t.Fatalf("expected 8 checks (btf + 6 bpf + tracefs), got %d: %+v", len(rep.Checks), rep.Checks)
	}
	// fentry 与 tracefs 检查必须存在（#20 特性位对齐），非 Linux 上应如实 unsupported。
	assertCheckPresent(t, rep, CheckFentry)
	assertCheckPresent(t, rep, CheckTracefs)
	if runtime.GOOS != "linux" {
		if rep.Supports(CheckFentry) || rep.Supports(CheckTracefs) {
			t.Fatalf("non-Linux must not report fentry/tracefs supported")
		}
	}
	if runtime.GOOS != "linux" && rep.Supports(CheckBPFSyscall) {
		t.Fatalf("non-Linux must not report bpf_syscall supported")
	}
	for _, dec := range Plan(DefaultRequirements(), rep) {
		if dec.Reason == PerfEventExemptNote {
			// perf_event 直挂探针（profile_oncpu）不经 bpf() 门控，恒判可用。
			continue
		}
		if dec.Enabled && !rep.Supports(CheckBPFSyscall) {
			t.Fatalf("probe enabled without bpf_syscall: %+v", dec)
		}
	}
}
