// Command ebpf_sensor 是受管节点上的内核观测插件入口。
//
// 两种模式：
//
//	-doctor（默认）：内核 eBPF 能力探测，输出结构化 JSON 报告（含各探针
//	 启用/降级决策）；内核不支持 eBPF 属于预期环境状态（supported=false），
//	 以 0 码退出。
//
//	-probe <列表>：常驻运行指定探针（sched,blockio,tcp,oom；all=全部），
//	 按 JSON Lines 向 stdout 输出：
//	   · bpf-event/v1 契约事件（经共享校验器把关，见 internal/bpfevent）；
//	   · 直方图产物（与事件经 artifact_ref 配对）；
//	   · probe.status / sched.stats 等传感器本地记录（#8 分级遥测管道前的过渡通道）。
//	 探针按能力探测结果自动降级；SIGINT/SIGTERM 触发全部 BPF 资源卸载。
//
//	-ttl > 0 时为诊断模式：探针到期自动卸载（#14 TTL 看门狗雏形）。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/budget"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/cri"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/emit"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/lease"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/blockio"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/fs"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/irq"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/offcpu"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/oom"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/profile"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/reclaim"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/sched"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/tcp"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/vfs"
)

// pluginVersion 是插件版本（与 ebpf_sensor.yml 保持一致）。
const pluginVersion = "v0.2.0"

func main() {
	doctor := flag.Bool("doctor", false, "探测内核 eBPF 能力并输出结构化 JSON 报告（含各探针启用/降级决策）")
	probeList := flag.String("probe", "", "常驻运行的探针列表（逗号分隔：sched,blockio,tcp,oom,reclaim,vfs,irq,offcpu,profile,fs；all=全部），按行输出 JSON 事件")
	interval := flag.Duration("interval", 15*time.Second, "探针聚合窗口（15s~60s）")
	slowIO := flag.Duration("slow-io-threshold", 100*time.Millisecond, "慢 IO 事件阈值（blockio 探针）")
	slowFsync := flag.Duration("slow-fsync-threshold", 100*time.Millisecond, "慢 fsync 阈值（vfs 探针）")
	offcpuThreshold := flag.Duration("offcpu-threshold", 10*time.Millisecond, "Off-CPU 计入阈值（offcpu 探针）")
	profileFreq := flag.Int("profile-freq", 99, "On-CPU 采样频率 Hz（白名单 19/49/99，profile 探针）")
	profileDuration := flag.Duration("profile-duration", 60*time.Second, "On-CPU 采样时长（硬上限 300s，到期自动卸载）")
	profilePID := flag.Int("profile-pid", -1, "On-CPU 采样目标 PID（-1 = 全机）")
	ttl := flag.Duration("ttl", 0, "探针自动卸载 TTL；>0 时到期强制卸载（诊断模式）")
	mapBudget := flag.Int64("map-budget", budget.DefaultBytes, "BPF map 内存预算上限（字节；<=0 取默认 32MiB，#14）")
	detectTimeout := flag.Duration("timeout", 10*time.Second, "单次能力探测的超时时间")
	flag.Parse()

	switch {
	case *doctor:
		runDoctor(*detectTimeout)
	case *probeList != "":
		runProbes(*probeList, *interval, *slowIO, *slowFsync, *ttl, *mapBudget,
			*offcpuThreshold, *profileDuration, *profileFreq, *profilePID)
	default:
		fmt.Fprintln(os.Stderr, "未选择模式：使用 -doctor 查看能力报告，或 -probe <列表> 常驻运行探针")
		os.Exit(2)
	}
}

// runDoctor 输出能力探测报告与各探针调度决策。
func runDoctor(timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	det := features.NewDetector()
	rep := det.Detect(ctx)
	decisions := features.Plan(features.DefaultRequirements(), rep)

	out := struct {
		Plugin    string                   `json:"plugin"`
		Version   string                   `json:"version"`
		Supported bool                     `json:"supported"`
		Report    features.Report          `json:"report"`
		Features  []features.FeatureBit    `json:"features"`
		Probes    []features.ProbeDecision `json:"probes"`
		Lease     lease.State              `json:"probe_lease"`
	}{
		Plugin:    "ebpf_sensor",
		Version:   pluginVersion,
		Supported: rep.Supports(features.CheckBPFSyscall),
		Report:    rep,
		Features:  features.SharedFeatureBits(rep),
		Probes:    decisions,
		Lease:     lease.New("").Inspect(),
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintf(os.Stderr, "encode doctor report: %v\n", err)
		os.Exit(1)
	}
	// 注意：内核不支持 eBPF 属于预期环境状态（supported=false），不以非零码退出，
	// 避免宿主插件监控将「内核不兼容」误判为插件崩溃并反复重启。
}

// runProbes 按能力探测结果启动所选探针，阻塞至信号或 TTL 到期。
func runProbes(list string, interval, slowIO, slowFsync, ttl time.Duration, mapBudget int64,
	offcpuThreshold, profileDuration time.Duration, profileFreq, profilePID int) {
	names := parseProbeList(list)
	if len(names) == 0 {
		fmt.Fprintf(os.Stderr, "无效的探针列表：%q（可选 sched,blockio,tcp,oom,reclaim,vfs,irq,offcpu,profile,fs 或 all）\n", list)
		os.Exit(2)
	}

	det := features.NewDetector()
	ctx, cancel := signalContext()
	defer cancel()
	rep := det.Detect(ctx)

	if interval <= 0 {
		interval = probes.Options{}.NormalizedInterval()
	}

	em := emit.New(os.Stdout, "", probes.HostnameResourceID())

	// #14：RLIMIT_MEMLOCK 提升（老内核 ≤5.10 需要；≥5.11 由 CAP_BPF 管理，
	// 失败不致命，如实记录）。SIGKILL 时内核自动回收本进程全部 BPF 资源。
	ml, mlErr := budget.RaiseMemlock()
	cgroupPath, cgErr := budget.CurrentCgroupPath()
	_ = em.EmitSensorRecord("budget.status", map[string]any{
		"phase":          "runner-started",
		"map_budget":     mapBudget,
		"memlock_before": ml.BeforeCur,
		"memlock_after":  ml.AfterCur,
		"memlock_raised": ml.Raised,
		"memlock_error":  errString(mlErr),
		"cgroup":         cgroupPath,
		"cgroup_error":   errString(cgErr),
	})

	// #20：宿主侧本地探针租约（/run/system-monitor-probe/probe.lease）。
	// 挂载常驻探针前 Acquire；被有效占用（system-monitor 或双实例）时
	// 输出结构化 lease 状态并拒绝运行；运行期按 TTL/3 续约，退出时释放。
	lm := lease.New("")
	acquired, acqErr := lm.Acquire(lease.OwnerSensor, os.Getpid(), names, lease.DefaultTTL, mapBudget)
	if acqErr != nil {
		var held *lease.HeldError
		reason := acqErr.Error()
		if errors.As(acqErr, &held) {
			_ = em.EmitSensorRecord("lease.status", map[string]any{
				"phase":      "conflict",
				"holder":     held.Lease.Owner,
				"holder_pid": held.Lease.PID,
				"expires_at": held.Lease.ExpiresAt,
				"probes":     held.Lease.Probes,
			})
		}
		_ = em.EmitSensorRecord("probe.status", map[string]any{
			"probe":  names,
			"phase":  "skipped",
			"reason": "probe lease unavailable: " + reason,
		})
		return
	}
	_ = em.EmitSensorRecord("lease.status", map[string]any{
		"phase":      "acquired",
		"owner":      acquired.Owner,
		"pid":        acquired.PID,
		"probes":     acquired.Probes,
		"expires_at": acquired.ExpiresAt,
		"path":       lm.Path(),
	})
	go func() {
		t := time.NewTicker(lease.DefaultTTL / 3)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, err := lm.Renew(lease.OwnerSensor, os.Getpid(), lease.DefaultTTL); err != nil {
					_ = em.EmitSensorRecord("lease.status", map[string]any{
						"phase": "renew-failed", "reason": err.Error(),
					})
				}
			}
		}
	}()
	defer func() {
		if err := lm.Release(lease.OwnerSensor, os.Getpid()); err != nil {
			_ = em.EmitSensorRecord("lease.status", map[string]any{
				"phase": "release-failed", "reason": err.Error(),
			})
		}
	}()

	_ = em.EmitSensorRecord("probe.status", map[string]any{
		"probe":    names,
		"phase":    "runner-started",
		"kernel":   rep.KernelRelease,
		"arch":     rep.Arch,
		"interval": interval.Seconds(),
		"ttl_s":    ttl.Seconds(),
	})

	// #15：容器/K8s 元数据富化（只读）。无 CRI socket 的节点整体跳过，
	// 不报错刷屏；解析失败的容器事件不带容器标签（绝不猜测）。
	resolver, closeCRI := newCRIResolver(em)
	defer closeCRI()

	var run []probes.Probe
	for _, n := range names {
		switch n {
		case "sched":
			run = append(run, sched.New(em, interval, probes.HostnameResourceID()))
		case "blockio":
			run = append(run, blockio.New(em, interval, slowIO, probes.HostnameResourceID()))
		case "fs":
			run = append(run, fs.New(em, interval, probes.HostnameResourceID()))
		case "tcp":
			run = append(run, tcp.New(em, interval, probes.HostnameResourceID()))
		case "oom":
			run = append(run, oom.New(em, interval, probes.HostnameResourceID()))
		case "reclaim":
			pb := reclaim.New(em, interval, probes.HostnameResourceID())
			pb.SetContainerEnricher(resolver)
			run = append(run, pb)
		case "vfs":
			pb := vfs.New(em, interval, slowFsync, probes.HostnameResourceID())
			pb.SetContainerEnricher(resolver)
			run = append(run, pb)
		case "irq":
			pb := irq.New(em, interval, probes.HostnameResourceID())
			pb.SetContainerEnricher(resolver)
			run = append(run, pb)
		case "offcpu":
			run = append(run, offcpu.New(em, interval, offcpuThreshold, probes.HostnameResourceID()))
		case "profile":
			// On-CPU 火焰图：按需诊断（无 BPF 残留，时限到期自动卸载）。
			run = append(run, profile.New(em, interval, profileFreq, profileDuration, profilePID, probes.HostnameResourceID()))
		default:
			// 其余探针随后续提交接入。
		}
	}
	if len(run) == 0 {
		fmt.Fprintln(os.Stderr, "没有可运行的探针（本构建可能尚未编译进该探针）")
		os.Exit(2)
	}

	opts := probes.Options{Interval: interval, TTL: ttl, Budget: budget.New(mapBudget)}
	if err := probes.Run(ctx, run, rep, opts, em); err != nil {
		fmt.Fprintf(os.Stderr, "probe run: %v\n", err)
		os.Exit(1)
	}
}

// errString 错误转字符串（nil → 空串），用于结构化记录。
func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// newCRIResolver 构建容器元数据富化器（#15）：检测本地 CRI socket，
// 有则建立 gRPC Lister + 短 TTL 缓存；无/失败输出 cri.status 并返回
// 禁用态 Resolver（探针侧自动省略容器标签）。第二返回值释放连接（幂等）。
func newCRIResolver(em *emit.Emitter) (*cri.Resolver, func()) {
	noop := func() {}
	sock := cri.DetectSocket(nil)
	if sock == "" {
		_ = em.EmitSensorRecord("cri.status", map[string]any{
			"enabled": false, "reason": "no CRI socket detected (host-only enrichment)",
		})
		return cri.New("", nil, 0, 0, 0), noop
	}
	lister, closeFn, err := cri.Dial(sock, 0)
	if err != nil {
		_ = em.EmitSensorRecord("cri.status", map[string]any{
			"enabled": false, "socket": sock, "reason": err.Error(),
		})
		return cri.New("", nil, 0, 0, 0), noop
	}
	r := cri.New(sock, lister, 0, 0, 0)
	_ = em.EmitSensorRecord("cri.status", map[string]any{
		"enabled": true, "socket": sock,
		"refresh_after_s": r.RefreshAfter.Seconds(),
		"entry_ttl_s":     r.EntryTTL.Seconds(),
		"negative_ttl_s":  r.NegativeTTL.Seconds(),
	})
	return r, closeFn
}

// parseProbeList 解析逗号分隔的探针列表；all 展开为全部已知探针。
func parseProbeList(s string) []string {
	all := []string{"sched", "blockio", "tcp", "oom", "reclaim", "vfs", "irq", "offcpu", "profile", "fs"}
	parts := strings.Split(s, ",")
	var out []string
	seen := map[string]bool{}
	for _, p := range parts {
		p = strings.TrimSpace(strings.ToLower(p))
		if p == "" {
			continue
		}
		if p == "all" {
			out = all
			return out
		}
		for _, k := range all {
			if p == k && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// signalContext 返回在 SIGINT/SIGTERM 时取消的 context。
func signalContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-ch
		cancel()
		// 二次信号直接退出，避免卡死的探针阻止回收。
		<-ch
		os.Exit(1)
	}()
	return ctx, cancel
}
