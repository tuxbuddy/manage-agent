package main

// 事件触发的厂商协议只读取证（issue #74）：kmsg I/O 错误或 SMART 计数
// 上升触发 → 立即执行 nvme-cli / smartctl 只读取证 → 结构化结论进指标面
// （disk_health.forensics.status）与 Evidence Contract（disk.smart + nvme/
// scsi 取证节）→ 同设备冷却；冷却期内原始事件由既有 buildEvidence 独立
// 记录，绝不因冷却丢失（blockio.error / disk.smart 计数照发）。
//
// 参照华佗 blk_device_health{,_runtime,_parser}：
//   - 触发面：block I/O 错误事件 + 周期样本计数上升（本仓无 MD/NVMe
//     超时事件源，kmsg 窗口错误即内核侧错误事件的等价物）；
//   - 协议分工：NVMe 走 nvme-cli（smart-log + error-log），SCSI/ATA 走
//     smartctl（--health --attributes --log=error --json=c）；
//   - 状态机：ok / partial / unsupported / timeout / error（结构化，
//     CLI 缺失不进安装强依赖）；老版本 smartctl 无 JSON → 回退 -H 文本
//     只取总体健康；
//   - 有界：只读命令、单命令超时上限、单轮设备上限、输出字节上限、
//     NVMe 错误日志 ≤8 条，串行逐设备执行。
//
// 冷却：以取证**完成时刻**起算（执行中+结束后 60s，华佗同口径；本插件
// 单轮内每设备至多执行一次，跨轮冷却靠状态文件持久化），负值关闭取证面。

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"
)

// 取证状态（华佗 CollectionStatus 同集合 + 本仓冷却态）。
const (
	ForensicOK          = "ok"          // 取证成功且无附加原因
	ForensicPartial     = "partial"     // 有可信证据但带附加原因（解析不完整/退出码异常）
	ForensicUnsupported = "unsupported" // 工具链缺失等结构性不支持
	ForensicTimeout     = "timeout"     // 命令超时上限触发
	ForensicError       = "error"       // 执行/解析失败
	ForensicCooldown    = "cooldown"    // 冷却期内被抑制（未执行命令）
)

// 结构化取证原因（华佗 CollectionReason* 同名，稳定可聚合）。
const (
	reasonToolUnavailable = "tool_unavailable"
	reasonTimeout         = "timeout"
	reasonExecError       = "exec_error"
	reasonOutputTooLarge  = "output_too_large"
	reasonParseError      = "parse_error"
)

// 触发类型（标签值域有界）。
const (
	ForensicTriggerKmsg  = "kmsg_io_error" // kmsg 窗口内该盘有 I/O 错误
	ForensicTriggerTrend = "smart_trend"   // SMART 计数较上次基线上升
)

const (
	// forensicsMaxOutput 单命令输出上限（字节；华佗 evidenceOutputLimit 同值）。
	forensicsMaxOutput = 256 << 10
	// forensicsMaxErrorLog 保留的 NVMe 错误日志条数（华佗 maxEvidenceEntries 同值）。
	forensicsMaxErrorLog = 8
	// maxForensicsPerRound 单轮取证设备上限：防止触发风暴把整轮采集拖过
	// 插件超时（未执行的设备下轮触发仍在，不丢失）。
	maxForensicsPerRound = 8
	// DefaultForensicsCooldown 默认冷却时长（华佗 evidenceCooldown 同值）。
	DefaultForensicsCooldown = 60 * time.Second
	// DefaultForensicsTimeout 默认单命令超时（华佗 evidenceCommandTimeout 同值）。
	DefaultForensicsTimeout = 5 * time.Second
)

// NVMeForensics 是 NVMe 只读取证节（字段对齐华佗 types.NVMeHealthEvidence，
// json 名同控制面/华佗口径；随 disk.smart 证据记录透传）。
type NVMeForensics struct {
	CriticalWarning  *uint8            `json:"critical_warning,omitempty"`
	MediaErrorsTotal *uint64           `json:"media_errors_total,omitempty"`
	ErrorLog         *[]NVMeErrorEntry `json:"error_log,omitempty"`
}

// NVMeErrorEntry 是一条 NVMe Error Information Log（零值有意义，不用
// omitempty——对齐华佗「Fields deliberately do not use omitempty」）。
type NVMeErrorEntry struct {
	StatusCodeType uint8  `json:"status_code_type"`
	StatusCode     uint8  `json:"status_code"`
	NSID           uint32 `json:"nsid"`
	LBA            uint64 `json:"lba"`
}

// SCSIForensics 是 SCSI/ATA 只读取证节（字段对齐华佗 types.SCSIHealthEvidence）。
type SCSIForensics struct {
	SmartPassed          *bool                     `json:"smart_passed,omitempty"`
	InformationException *SCSIInformationException `json:"information_exception,omitempty"`
	Temperature          *SCSITemperature          `json:"temperature,omitempty"`
	GrownDefectCount     *uint64                   `json:"grown_defect_count,omitempty"`
	Read                 *SCSIErrorStats           `json:"read,omitempty"`
	Write                *SCSIErrorStats           `json:"write,omitempty"`
	Verify               *SCSIErrorStats           `json:"verify,omitempty"`
	PendingDefects       *SCSIPendingDefects       `json:"pending_defects,omitempty"`
}

// SCSIInformationException 是设备上报的 ASC/ASCQ 对。
type SCSIInformationException struct {
	ASC  uint8 `json:"asc"`
	ASCQ uint8 `json:"ascq"`
}

// SCSITemperature 是当前温度与 trip 阈值（两者齐备才产出）。
type SCSITemperature struct {
	CurrentCelsius int64 `json:"current_celsius"`
	TripCelsius    int64 `json:"trip_celsius"`
}

// SCSIErrorStats 是 read/write/verify 一组错误计数。
type SCSIErrorStats struct {
	GigabytesProcessed       *float64 `json:"gigabytes_processed,omitempty"`
	DelayedCorrections       *uint64  `json:"delayed_corrections,omitempty"`
	RereadRewriteCorrections *uint64  `json:"reread_rewrite_corrections,omitempty"`
	UncorrectedErrors        *uint64  `json:"uncorrected_errors,omitempty"`
}

// SCSIPendingDefects 是待处理缺陷总数与有界样例 LBA（指针空切片表示
// 「成功读到空列表」，与缺席区分）。
type SCSIPendingDefects struct {
	Count      uint64    `json:"count"`
	SampleLBAs *[]uint64 `json:"sample_lbas,omitempty"`
}

// ForensicResult 是单设备一次取证的完整结论（含冷却抑制态）。
type ForensicResult struct {
	Dev      string         // 设备名（sda / nvme0n1）
	Trigger  string         // 触发串（kmsg_io_error / smart_trend，可逗号连接）
	Source   string         // nvme-cli / smartctl（协议分工，冷却行也携带）
	Status   string         // ok|partial|unsupported|timeout|error|cooldown
	Reasons  []string       // 结构化原因（有界去重）
	NVMe     *NVMeForensics // NVMe 取证节（NVMe 协议）
	SCSI     *SCSIForensics // SCSI/ATA 取证节（smartctl 协议）
	Executed bool           // 是否真正执行了命令（cooldown 抑制时为 false）
}

// ---- 命令执行面（只读、有界、可注入） ----

// forensicCmdResult 是一条取证命令的执行结论。
type forensicCmdResult struct {
	Out      string
	ExitCode int  // 0=成功；>0=命令退出码；-1=spawn 失败/被杀
	TimedOut bool // 触达单命令超时上限
	TooLarge bool // 输出超过字节上限（Out 已截断）
}

// forensicRunFn 执行命令（注入点：单测假实现；生产走 exec）。
// 返回 (输出, 退出码, 错误)；spawn 失败时退出码 -1。
type forensicRunFn func(ctx context.Context, bin string, args ...string) (string, int, error)

// realForensicRun 是生产实现：exec.CommandContext + 合并输出。
func realForensicRun(ctx context.Context, bin string, args ...string) (string, int, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	return string(out), code, err
}

// forensicsCollector 持有工具链路径与执行参数（CLI 可选：LookPath 缺失
// 是常态，结构化 unsupported 而非报错）。
type forensicsCollector struct {
	nvme     string // nvme-cli 路径（空 = 缺失）
	smartctl string // smartctl 路径（空 = 缺失）
	run      forensicRunFn
	timeout  time.Duration // 单命令超时
	maxBytes int           // 单命令输出上限
}

// newForensicsCollector 探测工具链（不存在是常态，不算错误）。
func newForensicsCollector(timeout time.Duration) *forensicsCollector {
	if timeout <= 0 {
		timeout = DefaultForensicsTimeout
	}
	fc := &forensicsCollector{
		run: realForensicRun, timeout: timeout, maxBytes: forensicsMaxOutput,
	}
	if p, err := exec.LookPath("nvme"); err == nil {
		fc.nvme = p
	}
	if p, err := exec.LookPath("smartctl"); err == nil {
		fc.smartctl = p
	}
	return fc
}

// exec 执行一条取证命令：超时上限 + 输出上限（超限截断并标记，不吞）。
func (f *forensicsCollector) exec(ctx context.Context, bin string, args ...string) forensicCmdResult {
	cctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	out, code, err := f.run(cctx, bin, args...)
	res := forensicCmdResult{Out: out, ExitCode: code}
	// 超时判定：真实 context 到期，或注入的假执行面直接回传 DeadlineExceeded。
	if cctx.Err() == context.DeadlineExceeded || errors.Is(err, context.DeadlineExceeded) {
		res.TimedOut = true
	}
	if err != nil && code >= 0 {
		// 非 ExitError 的错误（spawn 失败等）且未拿到真实退出码。
		var ee *exec.ExitError
		if !errors.As(err, &ee) && !res.TimedOut {
			res.ExitCode = -1
		}
	}
	if len(res.Out) > f.maxBytes {
		res.Out = res.Out[:f.maxBytes]
		res.TooLarge = true
	}
	return res
}

// reasonSet 是结构化原因的有界去重集合。
type reasonSet struct {
	seen   map[string]struct{}
	values []string
}

func (s *reasonSet) add(reason string) {
	if reason == "" {
		return
	}
	if s.seen == nil {
		s.seen = map[string]struct{}{}
	}
	if _, ok := s.seen[reason]; ok {
		return
	}
	s.seen[reason] = struct{}{}
	s.values = append(s.values, reason)
}

// cmdFailureReasonBeforeExit 判超时/输出超限/spawn 失败（退出码语义按
// 工具区分，交给调用方）。
func cmdFailureReasonBeforeExit(r forensicCmdResult) string {
	switch {
	case r.TooLarge:
		return reasonOutputTooLarge
	case r.TimedOut:
		return reasonTimeout
	case r.ExitCode < 0:
		return reasonExecError
	}
	return ""
}

// cmdFailureReason 在上面基础上把非零退出码折成 exec_error（nvme-cli 用：
// 其退出码是纯成败语义）。
func cmdFailureReason(r forensicCmdResult) string {
	if reason := cmdFailureReasonBeforeExit(r); reason != "" {
		return reason
	}
	if r.ExitCode != 0 {
		return reasonExecError
	}
	return ""
}

// collectionStatus 聚合取证状态（华佗 collectionStatus 同语义）：
// 有可信证据 → ok / partial；无证据 → 工具缺失 unsupported → 超时 timeout
// → 其余 error。
func collectionStatus(hasEvidence bool, reasons []string) string {
	if hasEvidence {
		if len(reasons) == 0 {
			return ForensicOK
		}
		return ForensicPartial
	}
	for _, r := range reasons {
		if r == reasonToolUnavailable {
			return ForensicUnsupported
		}
	}
	for _, r := range reasons {
		if r == reasonTimeout {
			return ForensicTimeout
		}
	}
	return ForensicError
}

// ---- 取证执行（协议分工） ----

// collectNVMe 走 nvme-cli：smart-log（critical_warning / media_errors）
// + error-log（≤8 条错误日志）。任一来源给出可信字段即保留证据（另一路
// 失败进 reasons → partial）；全部不可信 → nil + reasons。
func (f *forensicsCollector) collectNVMe(ctx context.Context, dev string) (*NVMeForensics, []string) {
	if f.nvme == "" {
		return nil, []string{reasonToolUnavailable}
	}
	devPath := "/dev/" + dev
	ev := &NVMeForensics{}
	trusted := false
	reasons := &reasonSet{}

	r := f.exec(ctx, f.nvme, "smart-log", "-o", "json", devPath)
	if reason := cmdFailureReason(r); reason != "" {
		reasons.add(reason)
	} else {
		smart, valid, complete := parseNVMeSmartLog([]byte(r.Out))
		if valid {
			ev.CriticalWarning = smart.CriticalWarning
			ev.MediaErrorsTotal = smart.MediaErrorsTotal
			trusted = true
		}
		if !valid || !complete {
			reasons.add(reasonParseError)
		}
	}

	r = f.exec(ctx, f.nvme, "error-log", "-e", "16", "-o", "json", devPath)
	if reason := cmdFailureReason(r); reason != "" {
		reasons.add(reason)
	} else {
		entries, valid, complete := parseNVMeErrorLog([]byte(r.Out))
		if valid {
			ev.ErrorLog = &entries
			trusted = true
		}
		if !valid || !complete {
			reasons.add(reasonParseError)
		}
	}

	if !trusted {
		return nil, reasons.values
	}
	return ev, reasons.values
}

// jsonOptionRejected 判定「老版本 smartctl 不认 --json」（回退 -H 文本
// 的信号；大小写不敏感，兼容不同版本报文）。
func jsonOptionRejected(r forensicCmdResult) bool {
	if r.ExitCode == 0 {
		return false
	}
	lower := strings.ToLower(r.Out)
	return strings.Contains(lower, "unrecognized option") &&
		strings.Contains(lower, "json")
}

// collectSCSI 走 smartctl：JSON 主路径（健康 + 属性 + 错误日志）；老版本
// 拒绝 --json → 回退 `-H` 文本只取总体健康（issue 降级口径）。
func (f *forensicsCollector) collectSCSI(ctx context.Context, dev string) (*SCSIForensics, []string) {
	if f.smartctl == "" {
		return nil, []string{reasonToolUnavailable}
	}
	devPath := "/dev/" + dev
	args := []string{"--health", "--attributes", "--log=error", "--json=c", devPath}

	r := f.exec(ctx, f.smartctl, args...)
	if reason := cmdFailureReasonBeforeExit(r); reason != "" {
		return nil, []string{reason}
	}
	if jsonOptionRejected(r) {
		// 回退：仅 -H 总体健康文本（共享同一超时上限由 exec 逐条兜底）。
		r = f.exec(ctx, f.smartctl, "-H", devPath)
		if reason := cmdFailureReasonBeforeExit(r); reason != "" {
			return nil, []string{reason}
		}
		ev := parseSmartctlHealthText([]byte(r.Out), r.ExitCode)
		reasons := &reasonSet{}
		if ev == nil {
			reasons.add(reasonParseError)
		}
		// smartctl 退出码位 0..2 = 命令行/设备访问/执行失败；3..7 是健康
		// 位（bit3 表示健康不达标，不是执行失败）。
		if r.ExitCode&0x07 != 0 {
			reasons.add(reasonExecError)
		}
		if ev == nil {
			return nil, reasons.values
		}
		return ev, reasons.values
	}

	evidence, trusted, complete, reportedExit := parseSCSIHealth([]byte(r.Out))
	reasons := &reasonSet{}
	if !trusted || !complete {
		reasons.add(reasonParseError)
	}
	exitStatus := r.ExitCode
	if reportedExit != nil {
		exitStatus |= int(*reportedExit)
	}
	if exitStatus&0x07 != 0 {
		reasons.add(reasonExecError)
	}
	if !trusted {
		return nil, reasons.values
	}
	return evidence, reasons.values
}

// ---- 触发与冷却 ----

// forensicTrigger 判定单设备本轮触发：kmsg 窗口内该盘有 I/O 错误，或
// SMART 计数较上次基线上升（周期样本的阈值穿越）。无触发返回空串。
func forensicTrigger(kmsgErrors int64, smart *SMARTData, prev *devState) string {
	var triggers []string
	if kmsgErrors > 0 {
		triggers = append(triggers, ForensicTriggerKmsg)
	}
	if smart != nil && prev != nil && len(trendDeltas(smart, prev)) > 0 {
		triggers = append(triggers, ForensicTriggerTrend)
	}
	return strings.Join(triggers, ",")
}

// inForensicCooldown 判断设备是否处于取证冷却（自上次**完成**时刻起
// cooldown 内）。状态缺失/损坏 → 不冷却（宁可多取证一次，不静默压制）。
func inForensicCooldown(lastAt string, cooldown time.Duration, now time.Time) bool {
	if lastAt == "" || cooldown <= 0 {
		return false
	}
	t, err := time.Parse(time.RFC3339, lastAt)
	if err != nil {
		return false
	}
	return now.Sub(t) < cooldown
}

// runDeviceForensics 对触发设备执行一次取证：冷却检查在前（抑制时不执行
// 任何命令），随后按协议分工执行并聚合状态。
func runDeviceForensics(ctx context.Context, fc *forensicsCollector, dev, trigger,
	lastAt string, cooldown time.Duration, now time.Time) ForensicResult {
	res := ForensicResult{Dev: dev, Trigger: trigger}
	if strings.HasPrefix(dev, "nvme") {
		res.Source = "nvme-cli"
	} else {
		res.Source = "smartctl"
	}
	if inForensicCooldown(lastAt, cooldown, now) {
		res.Status = ForensicCooldown
		return res // 冷却期：原始事件已由指标/证据面独立记录
	}
	res.Executed = true
	if fc == nil {
		// 取证面未配置（理论上由调用方闸住）：按结构性不支持上报。
		res.Status = ForensicUnsupported
		res.Reasons = []string{reasonToolUnavailable}
		return res
	}
	if res.Source == "nvme-cli" {
		res.NVMe, res.Reasons = fc.collectNVMe(ctx, dev)
	} else {
		res.SCSI, res.Reasons = fc.collectSCSI(ctx, dev)
	}
	res.Status = collectionStatus(res.NVMe != nil || res.SCSI != nil, res.Reasons)
	return res
}
