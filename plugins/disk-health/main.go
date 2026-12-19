// Command disk_health 是磁盘 SMART 健康与坏盘预警周期采集插件
// （manage-agent#44 第 4 条）。
//
// 明确的非 eBPF 边界：SMART 是磁盘协议层能力（用户态 SG_IO / NVMe ioctl），
// eBPF 看不到——本插件不伪装成 eBPF 能力，走插件数据通道（SDK → agent）。
//
// 采集链路（逐级降级，绝不静默）：
//  1. smartctl -A：ATA 三要素（Reallocated / Pending / Uncorrectable）
//     与 NVMe 健康项（Media and Data Integrity Errors / Percentage Used /
//     Critical Warning）；smartctl 缺失时 NVMe 设备回退 nvme-cli smart-log；
//  2. SMART 不可达（USB 桥接 / RAID，issue 真实案例）→ 兜底有界扫描
//     /dev/kmsg 的 blk_update_request: I/O error / Buffer I/O error 行；
//  3. 双不可用 → status=unsupported + 结构化原因；
//  4. 硬件旁路源（issue #57/#58）：EDAC 内存纠错（/sys/devices/system/edac
//     的 ce/ue 计数与 dimm 标签）与 hwmon 温度/电压/风扇（/sys/class/hwmon），
//     独立于 SMART 降级链——源缺失显式 unavailable + 结构化原因，绝不伪造
//     读数；温度越界（temp*_max/temp*_crit 或保守缺省阈值）计入
//     disk_health.risk（能归属到整盘的进该盘，平台芯片以 scope=platform）。
//
// 输出：disk_health 指标分组（risk 等级 + SMART 计数 + kmsg 计数 +
// 采集状态），标签有界；趋势（较上次上升）用插件工作目录的状态文件，
// 读写均 best-effort（首跑建基线，损坏则本轮无趋势并显式附注）。
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
)

// 插件标识与版本（与 disk_health.yml 保持一致）。
const (
	PluginName    = "disk_health"
	PluginVersion = "v1.0.0"
)

// setWorkingDir 把工作目录切到可执行文件所在目录：状态文件等相对路径
// 行为可预期（与 os-monitor 同款约定）。失败直接退出（路径不可预期时
// 继续跑会把状态写到未知位置）。
func setWorkingDir() {
	ex, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to get program path")
		os.Exit(1)
	}
	if err := os.Chdir(filepath.Dir(ex)); err != nil {
		fmt.Fprintln(os.Stderr, "Failed to change work dir")
		os.Exit(1)
	}
}

// pluginCapability 是与 manifest capabilities 同口径的能力声明（issue #6）。
func pluginCapability() *sdk.Capabilities {
	return &sdk.Capabilities{
		Name:             "linux.disk.health.read",
		Version:          "v1",
		Provider:         "manage-agent",
		RiskLevel:        sdk.RiskLevelLow,
		ReadOnly:         true,
		ApprovalRequired: false,
		Requirements: sdk.Requirements{
			OS:         "linux",
			Privileges: []string{"CAP_SYSLOG"},
		},
		Supports: sdk.Supports{Idempotency: true, Verification: true},
	}
}

func main() {
	lookback := flag.Duration("kmsg-lookback", 65*time.Minute,
		"kmsg 兜底扫描的时间回溯窗口（应大于采集周期以避免漏窗）")
	statePath := flag.String("state", "disk_health.state.json",
		"趋势状态文件路径（相对工作目录；读写均 best-effort）")
	smartTimeout := flag.Duration("smart-timeout", 8*time.Second,
		"单设备 SMART 读取超时（USB 桥接卡死不得拖垮整轮）")
	forensicsCooldown := flag.Duration("forensics-cooldown", DefaultForensicsCooldown,
		"同设备只读取证的冷却时长（事件触发；负值关闭取证面）")
	forensicsTimeout := flag.Duration("forensics-timeout", DefaultForensicsTimeout,
		"单条取证命令的超时上限")
	flag.Parse()

	setWorkingDir()

	// 能力声明：握手帧携带（与 manifest 同口径）。
	sdk.DeclarePluginCapabilities(pluginCapability())

	ctx, cancel := signalContext()
	defer cancel()
	res := collectAll(ctx, *lookback, *statePath, *smartTimeout,
		*forensicsCooldown, *forensicsTimeout)

	groups := buildGroups(&res)
	data := &agent.MetricsData{
		TsNs:   uint64(nowUnixNano()),
		Groups: groups,
	}
	if err := sdk.PushMetricsData(PluginName, PluginVersion, map[string]string{}, data); err != nil {
		fmt.Fprintf(os.Stderr, "push metric data failed: %v\n", err)
		os.Exit(1)
	}

	// Evidence Contract v0 证据面（issue #59）：坏盘/EDAC 预警与源缺席记录
	// 按 data_type=42 推送（控制面 bpftelemetry 摄取，可按 resource_id 查回）。
	// 无 findings 时不发帧（指标面已承载健康状态）。
	resourceID := nodeResourceID()
	evidence := buildEvidence(&res, resourceID, time.Now())
	// 事件触发取证记录（issue #74）与 findings 共享单轮上限（findings 优先）。
	forensicEv := buildForensicEvidence(res.Forensics, resourceID, time.Now())
	if over := len(evidence) + len(forensicEv) - maxEvidenceRecords; over > 0 {
		if over < len(forensicEv) {
			forensicEv = forensicEv[:len(forensicEv)-over]
		} else {
			forensicEv = nil
		}
	}
	evidence = append(evidence, forensicEv...)
	if err := pushEvidence(PluginName, PluginVersion, evidence); err != nil {
		fmt.Fprintf(os.Stderr, "push evidence failed: %v\n", err)
		os.Exit(1)
	}
}

// collectEnv 注入一轮采集的文件系统与命令面：单测用 fixture 树与假实现
// 替换（见 collectAllEnv），生产用 defaultEnv（绝对路径 + 真实工具链）。
type collectEnv struct {
	blockRoot string                        // /sys/block
	edacRoot  string                        // /sys/devices/system/edac
	hwmonRoot string                        // /sys/class/hwmon
	scanKmsg  func(cutoffUS int64) KmsgScan // /dev/kmsg 扫描
	uptime    func() (float64, error)       // /proc/uptime
	smart     *smartCollector               // smartctl / nvme-cli 探测结果
	// forensics 是事件触发取证面（issue #74）；nil = 关闭（单测注入假实现）。
	forensics *forensicsCollector
	// forensicsCooldown 是同设备取证冷却时长；<=0 关闭取证面。
	forensicsCooldown time.Duration
}

// defaultEnv 是生产环境的采集面（cooldown<=0 时取证面关闭）。
func defaultEnv(forensicsCooldown, forensicsTimeout time.Duration) collectEnv {
	env := collectEnv{
		blockRoot: "/sys/block",
		edacRoot:  "/sys/devices/system/edac",
		hwmonRoot: "/sys/class/hwmon",
		scanKmsg:  scanKmsg,
		uptime:    uptimeSeconds,
		smart:     newSmartCollector(),
	}
	if forensicsCooldown > 0 {
		env.forensics = newForensicsCollector(forensicsTimeout)
		env.forensicsCooldown = forensicsCooldown
	}
	return env
}

// collectAll 执行一轮完整采集（生产采集面；单测经 collectAllEnv 注入）。
func collectAll(ctx context.Context, lookback time.Duration, statePath string,
	smartTimeout, forensicsCooldown, forensicsTimeout time.Duration) CollectResult {
	return collectAllEnv(ctx, defaultEnv(forensicsCooldown, forensicsTimeout),
		lookback, statePath, smartTimeout)
}

// collectAllEnv 执行一轮完整采集（枚举磁盘 → SMART → kmsg 兜底 → EDAC →
// 风险评估 → 趋势状态）；env 注入文件系统与命令面。
func collectAllEnv(ctx context.Context, env collectEnv, lookback time.Duration, statePath string, smartTimeout time.Duration) CollectResult {
	var res CollectResult
	res.Lookback = lookback

	// 趋势状态：首跑（文件不存在）= 可建基线；损坏 = 本轮无趋势并附注。
	prev, stateErr := loadState(statePath)
	// 首跑（文件不存在）也算可建基线：本轮结束后落盘，下轮起有趋势。
	res.StateOK = stateErr == nil || os.IsNotExist(stateErr)
	if stateErr != nil && !os.IsNotExist(stateErr) {
		res.Note = "趋势状态文件不可读（本轮无趋势判定）: " + firstLine(stateErr.Error())
	}

	// kmsg 兜底扫描（时间下界用 /proc/uptime 换算；不可读则退化为全缓冲
	// 计数并显式标注——宁可多计也不漏）。
	var cutoff int64
	if up, err := env.uptime(); err == nil {
		if c := (up - lookback.Seconds()) * 1e6; c > 0 {
			cutoff = int64(c)
		}
	} else if res.Note == "" {
		res.Note = "/proc/uptime 不可读，kmsg 按全缓冲计数"
	}
	res.Kmsg = env.scanKmsg(cutoff)

	// EDAC 内存纠错源（issue #57）：独立于 SMART 降级链的硬件旁路源；
	// 缺失即显式附注（次要来源不可用不降级主状态），计数由指标面按源呈现。
	res.EDAC = collectEDAC(env.edacRoot)
	if res.EDAC.Note != "" {
		res.Note = joinNote(res.Note, "EDAC: "+res.EDAC.Note)
	}
	if !res.EDAC.Available {
		res.Note = joinNote(res.Note, "EDAC 源不可用（"+res.EDAC.Reason+"）")
	}

	// hwmon 温度/电压/风扇源（issue #58）：缺失显式附注（同 EDAC 口径）。
	res.Hwmon = collectHwmon(env.hwmonRoot)
	if res.Hwmon.Note != "" {
		res.Note = joinNote(res.Note, "hwmon: "+res.Hwmon.Note)
	}
	if !res.Hwmon.Available {
		res.Note = joinNote(res.Note, "hwmon 源不可用（"+res.Hwmon.Reason+"）")
	}

	// 枚举候选整盘。
	disks, diskErr := listCandidateDisks(env.blockRoot)
	if diskErr != nil {
		disks = nil
	}
	sc := env.smart
	if sc == nil {
		sc = &smartCollector{}
	}

	// hwmon 温度越界 → 风险归属（issue #58 判据 3）：能归到整盘的进该盘
	// assessInput.Temp，归不到的（CPU/主板等平台芯片）进平台风险。
	tempByDev, platformRisks := hwmonRiskFindings(res.Hwmon, disks)
	res.PlatformRisks = platformRisks

	now := time.Now().UTC().Format(time.RFC3339)
	newState := stateFile{Devices: map[string]devState{}}
	var smartOK int
	var smartErrs []string
	for _, dev := range disks {
		var sd *SMARTData
		var reason string
		if sc.smartctl != "" || sc.nvme != "" {
			cctx, cancel := context.WithTimeout(ctx, smartTimeout)
			sd, reason = sc.collect(cctx, dev)
			cancel()
		} else {
			reason = "smartctl/nvme-cli 均不在 PATH"
		}
		if sd != nil {
			smartOK++
		} else if reason != "" {
			// sd==nil 且 reason==""：standby 跳过（#122，休眠盘未唤醒），
			// 不是采集失败，不计入 degraded 列表。
			smartErrs = append(smartErrs, dev+": "+reason)
		}

		var pv *devState
		if res.StateOK {
			if s, ok := prev.Devices[dev]; ok {
				pv = &s
			}
		}
		v := assessDevice(assessInput{
			Dev:           dev,
			SMART:         sd,
			SMARTErr:      reason,
			KmsgErrors:    kmsgErrorsForDisk(res.Kmsg, dev),
			KmsgAvailable: res.Kmsg.Available,
			Prev:          pv,
			StateOK:       res.StateOK,
			Temp:          tempByDev[dev],
		})
		if sd != nil && res.StateOK {
			newState.Devices[dev] = nextState(sd, now)
		}
		res.Devices = append(res.Devices, DeviceResult{
			Dev:        dev,
			SMART:      sd,
			SMARTErr:   reason,
			Level:      v.Level,
			Reason:     v.Reason,
			KmsgErrors: kmsgErrorsForDisk(res.Kmsg, dev),
		})
	}

	// 事件触发的只读取证（issue #74）：触发判定 → 冷却检查 → 协议取证 →
	// 结论进 res.Forensics（指标/证据面），执行时刻进状态（跨轮冷却）。
	// 冷却期原始事件由上面的 kmsg 归属计数与 buildEvidence 独立保存。
	forensicTimes := map[string]string{}
	if res.StateOK {
		for k, v := range prev.Forensics {
			forensicTimes[k] = v
		}
	}
	forensicRan := false
	if env.forensics != nil && env.forensicsCooldown > 0 {
		nowT := time.Now().UTC().Truncate(time.Second)
		executed := 0
		var skipped []string
		for i := range res.Devices {
			d := &res.Devices[i]
			var pv *devState
			if res.StateOK {
				if s, ok := prev.Devices[d.Dev]; ok {
					pv = &s
				}
			}
			trigger := forensicTrigger(d.KmsgErrors, d.SMART, pv)
			if trigger == "" {
				continue
			}
			if executed >= maxForensicsPerRound {
				// 单轮设备上限：未执行的下轮触发仍在（不丢失，只延后）。
				skipped = append(skipped, d.Dev)
				continue
			}
			fr := runDeviceForensics(ctx, env.forensics, d.Dev, trigger,
				forensicTimes[d.Dev], env.forensicsCooldown, nowT)
			res.Forensics = append(res.Forensics, fr)
			if fr.Executed {
				executed++
				forensicTimes[d.Dev] = nowT.Format(time.RFC3339)
				forensicRan = true
			}
		}
		if len(skipped) > 0 {
			res.Note = joinNote(res.Note,
				"取证单轮上限 "+itoa(maxForensicsPerRound)+" 台，未执行下轮继续: "+
					strings.Join(skipped, ","))
		}
	}

	// 采集覆盖度：主来源 = SMART；不可达时 kmsg 兜底；双不可用 unsupported。
	switch {
	case diskErr != nil && !res.Kmsg.Available:
		res.Mode, res.Status = "unsupported", "unsupported"
		res.Reason = "枚举 /sys/block 失败（" + firstLine(diskErr.Error()) +
			"）且 /dev/kmsg 不可读（" + res.Kmsg.Reason + "）"
	case diskErr != nil:
		res.Mode, res.Status = "kmsg", "degraded"
		res.Reason = "枚举 /sys/block 失败（" + firstLine(diskErr.Error()) + "），仅 kmsg 兜底"
	case smartOK > 0:
		res.Mode, res.Status = "smart", "ok"
		if !res.Kmsg.Available {
			res.Note = joinNote(res.Note, "kmsg 兜底不可用（主来源健康，不降级）: "+res.Kmsg.Reason)
		}
	case res.Kmsg.Available:
		res.Mode, res.Status = "kmsg", "degraded"
		res.Reason = "SMART 不可达（smartctl/nvme-cli 缺失或全部设备读取失败）: " +
			strings.Join(smartErrs, "; ")
	default:
		res.Mode, res.Status = "unsupported", "unsupported"
		res.Reason = "SMART 不可达（" + strings.Join(smartErrs, "; ") +
			"）且 /dev/kmsg 不可读（" + res.Kmsg.Reason + "）"
	}
	if diskErr != nil && res.Mode == "smart" {
		res.Note = joinNote(res.Note, "枚举 /sys/block 部分失败: "+firstLine(diskErr.Error()))
	}
	if len(disks) == 0 && diskErr == nil {
		res.Note = joinNote(res.Note, "未发现候选磁盘（/sys/block 无 sd/vd/nvme 等整盘）")
	}

	// 趋势状态落盘（best-effort；有 SMART 数据才更新基线）。取证冷却
	// 时间戳随状态持久化；仅取证更新（本轮无可写 SMART 基线）时保留上一轮
	// 趋势基线，绝不清掉。
	newState.Forensics = forensicTimes
	if forensicRan && len(newState.Devices) == 0 {
		newState.Devices = prev.Devices
	}
	if res.StateOK && (len(newState.Devices) > 0 || forensicRan) {
		if err := saveState(statePath, newState); err != nil {
			res.Note = joinNote(res.Note, "趋势状态写入失败: "+firstLine(err.Error()))
		}
	}
	return res
}

// kmsgErrorsForDisk 把 kmsg 的按设备计数归到整盘（分区名 sda1 / nvme0n1p2
// 归到整盘 sda / nvme0n1；识别不了的留在全局）。
func kmsgErrorsForDisk(scan KmsgScan, disk string) int64 {
	var sum int64
	for name, n := range scan.ByDev {
		if name == disk || isPartitionOf(name, disk) {
			sum += n
		}
	}
	return sum
}

// isPartitionOf 判断 kmsg 设备名是否为整盘的分区：
// sda1→sda（余缀以数字开头）、nvme0n1p2 / mmcblk0p1→（余缀 p+数字）。
func isPartitionOf(name, disk string) bool {
	if !strings.HasPrefix(name, disk) || len(name) <= len(disk) {
		return false
	}
	rest := name[len(disk):]
	if isDigit(rest[0]) {
		return true
	}
	return rest[0] == 'p' && len(rest) > 1 && isDigit(rest[1])
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + "; " + b
}

func nowUnixNano() int64 { return time.Now().UnixNano() }

// signalContext 返回 SIGINT/SIGTERM 取消的上下文（本轮采集被中断时
// 让 smartctl 子进程一并退出）。
func signalContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-ch
		cancel()
	}()
	return ctx, cancel
}
