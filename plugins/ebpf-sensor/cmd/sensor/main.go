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
//
// 授权边界（manage-agent#16 验收 4）：-probe 是本机 root CLI，真正的
// 「未授权拒绝 + 审计」主防线在调用层——manage-service 诊断任务审批 +
// manage-agent 策略（internal/policy CheckAction）在下发/执行前裁决。本二进制
// 侧提供可选的 -policy-file 本地闸门：指定后启动探针前先过
// CheckAction("diagnosis.probe")，拒绝时以稳定的 DENIED_BY_LOCAL_POLICY
// 语义发射 probe.status 审计记录并以退出码 3 拒绝执行（不加载任何 BPF）。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"strings"
	"syscall"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/policy"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/budget"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/cri"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/emit"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/lease"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/overhead"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes/anomaly"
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

// defaultOverheadInterval 是探针开销自观测的默认采样间隔（0 = 关闭）。
// #83 定案：默认关——不启动采样循环、不调用 bpf info 系统调用；运维排查
// 「是不是探针开销大」时用 -overhead-interval 30s 显式开启。
const defaultOverheadInterval = overhead.DefaultInterval

func main() {
	// #52 常驻开销门槛（rss_peak ≤ 50 MiB、cpu_steady ≤ 1%）的运行时收敛：
	//
	//   - GOGC=50：GC 目标从默认的 2×live 降到 1.5×live。窗口 dump 的
	//     瞬态分配（per-CPU map 快照、JSON 编码）在默认档会把堆推到 2×live
	//     才回收，VmRSS 跟着翻倍；1.5× 档把「堆振幅」直接压小三分之一，
	//     GC 频率的小幅上升（每次 mark 只扫 live）在本传感器的分配速率下
	//     可忽略（gctrace 实测 GC CPU ≈ 0%）。
	//   - GOMEMLIMIT=32 MiB：软内存上限。正常 live（紧凑共享 ksym 表 +
	//     探针缓冲，实测 6~16 MiB）远低于该值，不会触发持续 GC；一旦出现
	//     异常增长，GC 与 scavenger 会加速回收并把空闲页归还内核，让 VmRSS
	//     跟随 live 而不是 heap_sys（无上限时空闲 span 可滞留数分钟）。
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(32 << 20)

	doctor := flag.Bool("doctor", false, "探测内核 eBPF 能力并输出结构化 JSON 报告（含各探针启用/降级决策）")
	probeList := flag.String("probe", "", "常驻运行的探针列表（逗号分隔：sched,blockio,tcp,oom,reclaim,vfs,irq,offcpu,profile,fs,anomaly；all=全部），按行输出 JSON 事件")
	interval := flag.Duration("interval", 15*time.Second, "探针聚合窗口（15s~60s）")
	slowIO := flag.Duration("slow-io-threshold", 100*time.Millisecond, "慢 IO 事件阈值（blockio 探针）")
	slowFsync := flag.Duration("slow-fsync-threshold", 100*time.Millisecond, "慢 fsync 阈值（vfs 探针）")
	offcpuThreshold := flag.Duration("offcpu-threshold", 10*time.Millisecond, "Off-CPU 计入阈值（offcpu 探针）")
	profileFreq := flag.Int("profile-freq", 99, "On-CPU 采样频率 Hz（白名单 19/49/99，profile 探针）")
	profileDuration := flag.Duration("profile-duration", 60*time.Second, "On-CPU 采样时长（硬上限 300s，到期自动卸载）")
	profilePID := flag.Int("profile-pid", -1, "On-CPU 采样目标 PID（-1 = 全机；与 -profile-cgroup 互斥）")
	profileCgroup := flag.String("profile-cgroup", "", "On-CPU 采样目标 cgroup 目录（cgroup v2 绝对路径或相对 /sys/fs/cgroup 的子路径；与 -profile-pid 互斥）")
	profileDebugDirs := flag.String("profile-debug-dirs", "/usr/lib/debug", "Build ID → 本地 debuginfo 搜索根（逗号分隔；.build-id/xx/yyyy.debug 布局，profile 探针 strip 符号化，epic#15 验收②）")
	profileDebuginfod := flag.Bool("profile-debuginfod", false, "显式开启 debuginfod 拉取符号（默认关闭：离线环境零外呼；单次请求 5s 超时有界）")
	profileDebuginfodURL := flag.String("profile-debuginfod-url", "https://debuginfod.elfutils.org", "debuginfod 服务基址（-profile-debuginfod 开启时生效，可指内网镜像）")
	policyFile := flag.String("policy-file", "", "节点本地策略 YAML（#29）；指定后 -probe 启动前执行 CheckAction(\"diagnosis.probe\")，拒绝时记录 DENIED_BY_LOCAL_POLICY 审计并以退出码 3 拒绝")
	ttl := flag.Duration("ttl", 0, "探针自动卸载 TTL；>0 时到期强制卸载（诊断模式）")
	mapBudget := flag.Int64("map-budget", budget.DefaultBytes, "BPF map 内存预算上限（字节；<=0 取默认 32MiB，#14）")
	overheadInterval := flag.Duration("overhead-interval", defaultOverheadInterval, "探针开销自观测采样间隔（默认 0=关闭；>0 显式开启，建议 30s；#83）")
	detectTimeout := flag.Duration("timeout", 10*time.Second, "单次能力探测的超时时间")
	memstatsEvery := flag.Duration("memstats-every", 0, "每 N 秒向 stderr 输出一行 runtime.ReadMemStats 诊断（#52 归因用；0=关闭）")
	cpuprofile := flag.String("cpuprofile", "", "把 CPU profile 写入该文件（#52 归因用；默认关闭）")
	flag.Parse()

	if *memstatsEvery > 0 {
		go dumpMemstatsLoop(*memstatsEvery)
	}
	// CPU profile 的收尾必须覆盖 os.Exit 路径（runProbes 的拒绝/错误退出
	// 会跳过 defer），因此显式保存停止函数并在 main 返回前统一调用。
	var stopCPUProfile func()
	if *cpuprofile != "" {
		f, err := os.Create(*cpuprofile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "create cpuprofile: %v\n", err)
			os.Exit(1)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			fmt.Fprintf(os.Stderr, "start cpuprofile: %v\n", err)
			os.Exit(1)
		}
		stopCPUProfile = func() {
			pprof.StopCPUProfile()
			_ = f.Close()
		}
	}

	exitCode := 0
	switch {
	case *doctor:
		runDoctor(*detectTimeout)
	case *probeList != "":
		exitCode = runProbes(probeOptions{
			list:                 *probeList,
			interval:             *interval,
			slowIO:               *slowIO,
			slowFsync:            *slowFsync,
			ttl:                  *ttl,
			mapBudget:            *mapBudget,
			overheadInterval:     *overheadInterval,
			offcpuThreshold:      *offcpuThreshold,
			profileDuration:      *profileDuration,
			profileFreq:          *profileFreq,
			profilePID:           *profilePID,
			profileCgroup:        *profileCgroup,
			profileDebugDirs:     *profileDebugDirs,
			profileDebuginfod:    *profileDebuginfod,
			profileDebuginfodURL: *profileDebuginfodURL,
			policyFile:           *policyFile,
		})
	default:
		fmt.Fprintln(os.Stderr, "未选择模式：使用 -doctor 查看能力报告，或 -probe <列表> 常驻运行探针")
		exitCode = 2
	}
	if stopCPUProfile != nil {
		stopCPUProfile()
	}
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

// dumpMemstatsLoop 每 d 秒向 stderr 输出一行 ReadMemStats 诊断（#52 常驻
// 开销归因；与 stdout 的 JSON Lines 契约通道互不干扰）。0 间隔不启动。
func dumpMemstatsLoop(d time.Duration) {
	t := time.NewTicker(d)
	defer t.Stop()
	for range t.C {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		fmt.Fprintf(os.Stderr,
			"MEMSTATS heap_alloc=%d heap_sys=%d heap_idle=%d heap_inuse=%d heap_released=%d "+
				"stack_inuse=%d mspan_inuse=%d mspan_sys=%d mcache_sys=%d other_sys=%d "+
				"gc_num=%d gc_cpu_frac=%.4f numgoroutine=%d\n",
			ms.HeapAlloc, ms.HeapSys, ms.HeapIdle, ms.HeapInuse, ms.HeapReleased,
			ms.StackInuse, ms.MSpanInuse, ms.MSpanSys, ms.MCacheSys, ms.OtherSys,
			ms.NumGC, ms.GCCPUFraction, runtime.NumGoroutine())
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

// probeOptions 是 runProbes 的参数集合（探针选择、窗口、诊断与授权选项）。
type probeOptions struct {
	list             string
	interval         time.Duration
	slowIO           time.Duration
	slowFsync        time.Duration
	ttl              time.Duration
	mapBudget        int64
	overheadInterval time.Duration
	offcpuThreshold  time.Duration
	profileDuration  time.Duration
	profileFreq      int
	profilePID       int
	profileCgroup    string
	// Build ID → debuginfo 符号源（epic#15 验收②）：本地搜索根逗号分隔、
	// debuginfod 显式开启 + 基址；默认离线安全（零外呼）。
	profileDebugDirs     string
	profileDebuginfod    bool
	profileDebuginfodURL string
	policyFile           string
}

// runProbes 按能力探测结果启动所选探针，阻塞至信号或 TTL 到期。
func runProbes(opts probeOptions) int {
	list := opts.list
	interval := opts.interval
	slowIO := opts.slowIO
	slowFsync := opts.slowFsync
	ttl := opts.ttl
	mapBudget := opts.mapBudget
	offcpuThreshold := opts.offcpuThreshold
	profileDuration := opts.profileDuration
	profileFreq := opts.profileFreq
	profilePID := opts.profilePID

	names := parseProbeList(list)
	if len(names) == 0 {
		fmt.Fprintf(os.Stderr, "无效的探针列表：%q（可选 sched,blockio,tcp,oom,reclaim,vfs,irq,offcpu,profile,fs,anomaly 或 all）\n", list)
		return 2
	}
	// profile 过滤范围互斥（fail closed：非法组合直接拒绝，不静默取其一）。
	if profilePID > 0 && opts.profileCgroup != "" {
		fmt.Fprintln(os.Stderr, "-profile-pid 与 -profile-cgroup 互斥（perf 事件无法同时按任务与 cgroup 过滤）")
		return 2
	}

	// epic#15 验收②：Build ID → debuginfo 符号源配置（默认离线安全——
	// 本地 /usr/lib/debug 搜索、debuginfod 关闭零外呼）。
	profile.SetDebuginfoOptions(splitComma(opts.profileDebugDirs),
		opts.profileDebuginfod, opts.profileDebuginfodURL, 0)

	det := features.NewDetector()
	ctx, cancel := signalContext()
	defer cancel()
	rep := det.Detect(ctx)

	if interval <= 0 {
		interval = probes.Options{}.NormalizedInterval()
	}

	em := emit.New(os.Stdout, "", probes.HostnameResourceID())

	// #16 验收 4：可选节点本地策略闸门（-policy-file）。拒绝时记录
	// DENIED_BY_LOCAL_POLICY 审计并退出——不提租约、不加载任何 BPF。
	if opts.policyFile != "" {
		if err := gateLocalPolicy(opts.policyFile, em, names); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			return 3
		}
	}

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
		return 0 // 租约冲突属结构化拒绝记录，沿用原退出码 0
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
			pb := sched.New(em, interval, probes.HostnameResourceID())
			pb.SetContainerEnricher(resolver)
			run = append(run, pb)
		case "blockio":
			pb := blockio.New(em, interval, slowIO, probes.HostnameResourceID())
			pb.SetContainerEnricher(resolver)
			run = append(run, pb)
		case "fs":
			pb := fs.New(em, interval, probes.HostnameResourceID())
			pb.SetContainerEnricher(resolver)
			run = append(run, pb)
		case "tcp":
			pb := tcp.New(em, interval, probes.HostnameResourceID())
			pb.SetContainerEnricher(resolver)
			run = append(run, pb)
		case "oom":
			pb := oom.New(em, interval, probes.HostnameResourceID())
			pb.SetContainerEnricher(resolver)
			run = append(run, pb)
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
		case "anomaly":
			// #73：hungtask/softlockup 内核异常事件（容器归属按被卡任务/
			// 当前任务 pid 富化）。
			pb := anomaly.New(em, interval, probes.HostnameResourceID())
			pb.SetContainerEnricher(resolver)
			run = append(run, pb)
		case "offcpu":
			pb := offcpu.New(em, interval, offcpuThreshold, probes.HostnameResourceID())
			// direct-reclaim 归因提示：仅当 reclaim 探针同进程运行时标注可对照。
			pb.SetReclaimActive(containsProbe(names, "reclaim"))
			// #61：补 offcpu 分支漏接的容器富化（SetContainerEnricher 此前
			// 定义了却从未注入）。
			pb.SetContainerEnricher(resolver)
			run = append(run, pb)
		case "profile":
			// On-CPU 火焰图：按需诊断（无 BPF 残留，时限到期自动卸载）。
			run = append(run, profile.New(em, interval, profileFreq, profileDuration,
				profilePID, opts.profileCgroup, probes.HostnameResourceID()))
		default:
			// 其余探针随后续提交接入。
		}
	}
	if len(run) == 0 {
		fmt.Fprintln(os.Stderr, "没有可运行的探针（本构建可能尚未编译进该探针）")
		return 2
	}

	// #83 开销自观测（默认关）：仅当 -overhead-interval > 0 时构造采样器；
	// 默认关闭路径不调用 SpecForBudget、不启动 goroutine、不触任何 bpf info。
	bud := budget.New(mapBudget)
	var ovSampler *overhead.Sampler
	if opts.overheadInterval > 0 {
		ovSampler = overhead.New(em, opts.overheadInterval, overheadTargets(run), bud)
	}
	runOpts := probes.Options{
		Interval: interval, TTL: ttl, Budget: bud,
		OnStarted: func() {
			if ovSampler != nil {
				go ovSampler.Run(ctx)
			}
		},
	}
	if err := probes.Run(ctx, run, rep, runOpts, em); err != nil {
		fmt.Fprintf(os.Stderr, "probe run: %v\n", err)
		return 1
	}
	return 0
}

// overheadTargets 把已构造的探针列表包装为开销采样目标（#83）：收集各探针
// 已加载 BPF 对象的遍历函数与 CollectionSpec 逐 map 预算估算（与 budget.status
// 同源）。无 BPF 资源的探针（profile_oncpu）只报告空列表。
func overheadTargets(run []probes.Probe) []overhead.Target {
	cpus := runtime.NumCPU()
	targets := make([]overhead.Target, 0, len(run))
	for _, p := range run {
		tgt := overhead.Target{Name: p.Name()}
		if w, ok := p.(probes.ResourceWalker); ok {
			tgt.Walk = w.WalkResources
		}
		if bp, ok := p.(probes.BudgetSpecProvider); ok {
			if spec, err := bp.SpecForBudget(); err == nil && spec != nil {
				tgt.MapEstimates = make(map[string]int64, len(spec.Maps))
				for name, ms := range spec.Maps {
					tgt.MapEstimates[name] = budget.EstimateMap(ms, cpus)
				}
			}
		}
		targets = append(targets, tgt)
	}
	return targets
}

// errString 错误转字符串（nil → 空串），用于结构化记录。
func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// splitComma 拆分逗号分隔列表（去空白、丢空项；空输入返回 nil → 走默认值）。
func splitComma(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// newCRIResolver 构建容器元数据富化器（#15）：检测本地 CRI socket，
// 有则建立 gRPC Lister + 短 TTL 缓存；无/失败输出 cri.status 并返回
// 禁用态 Resolver（探针侧自动省略容器标签）。第二返回值释放连接（幂等）。
//
// #63：CRI 可用时再尝试挂载 BPF 侧 pid→cgroup id 记录器（事件 pid 属
// 初始 pid namespace，私有 pid namespace 拓扑下直接读 /proc 整体失效）；
// 挂载失败不致命，降级为直接读 /proc（宿主拓扑依旧正确），如实记进
// cri.status 的 pid_source。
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
	pidSource := "proc-direct"
	var indexErr string
	if stop, ierr := r.AttachBPFIndex(); ierr == nil {
		pidSource = "bpf-cgroup-id"
		prev := closeFn
		closeFn = func() { stop(); prev() }
	} else {
		indexErr = ierr.Error()
	}
	status := map[string]any{
		"enabled": true, "socket": sock,
		"pid_source":      pidSource,
		"refresh_after_s": r.RefreshAfter.Seconds(),
		"entry_ttl_s":     r.EntryTTL.Seconds(),
		"negative_ttl_s":  r.NegativeTTL.Seconds(),
	}
	if indexErr != "" {
		status["pid_source_error"] = indexErr
	}
	_ = em.EmitSensorRecord("cri.status", status)
	return r, closeFn
}

// containsProbe 列表中是否含指定探针名。
func containsProbe(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

// gateLocalPolicy 执行节点本地策略闸门（#16 验收 4 / #29 引擎）：
//   - 读取 -policy-file 指定的 YAML（复用 config.Parse，缺失/损坏按
//     fail-closed 语义——策略引擎对非法配置一律拒绝）；
//   - CheckAction("diagnosis.probe") 裁决；拒绝时发射
//     probe.status{phase:"denied"} 审计记录（reason 带稳定的
//     DENIED_BY_LOCAL_POLICY 前缀）并返回错误，调用方以退出码 3 退出；
//   - 放行时同样留一条 phase="policy-checked" 审计记录（谁在何时过了哪道闸）。
//
// 授权主防线仍在调用层（manage-service 审批 + manage-agent 策略）；本闸门是
// 传感器进程内的最后一道本地裁决，二者不重复控制面语义。
func gateLocalPolicy(path string, em *emit.Emitter, names []string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		msg := fmt.Sprintf("%s: read policy file: %s: %v", policy.RejectionPrefix, path, err)
		auditPolicy(em, names, "denied", msg, "")
		return errors.New(msg)
	}
	cfg, err := config.Parse(data)
	if err != nil {
		msg := fmt.Sprintf("%s: parse policy file: %s: %v", policy.RejectionPrefix, path, err)
		auditPolicy(em, names, "denied", msg, "")
		return errors.New(msg)
	}
	eng := policy.New(cfg.Policy, nil) // log=nil → logx.Nop()，裁决语义不受影响
	d := eng.CheckAction("diagnosis.probe")
	if !d.Allowed {
		msg := d.Message() // "DENIED_BY_LOCAL_POLICY: <reason>: <detail>"
		auditPolicy(em, names, "denied", msg, eng.Version())
		return errors.New(msg)
	}
	auditPolicy(em, names, "policy-checked", "", eng.Version())
	return nil
}

// auditPolicy 发射策略闸门审计记录（传感器本地记录通道；调用层另有 agent 日志）。
func auditPolicy(em *emit.Emitter, names []string, phase, reason, policyVersion string) {
	fields := map[string]any{
		"probe":          names,
		"phase":          phase,
		"action":         "diagnosis.probe",
		"policy_version": policyVersion,
	}
	if reason != "" {
		fields["reason"] = reason
	}
	_ = em.EmitSensorRecord("probe.status", fields)
}

// parseProbeList 解析逗号分隔的探针列表；all 展开为全部已知探针。
func parseProbeList(s string) []string {
	all := []string{"sched", "blockio", "tcp", "oom", "reclaim", "vfs", "irq", "offcpu", "profile", "fs", "anomaly"}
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
