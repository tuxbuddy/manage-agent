// Package profile 实现按需 On-CPU 火焰图采样（manage-agent#16，On-CPU 部分）。
//
// 实现：perf_event（software cpu-clock，PERF_SAMPLE_IP|TID|CALLCHAIN|CPU）
// 按可配频率（默认 99Hz，允许 19/49/99）对全机（或指定 PID）采样；调用链
// 在用户态折叠为 folded-text：
//   - 内核地址经 /proc/kallsyms 符号化（internal/ksym）；
//   - 用户态地址在 -profile-pid 指定目标进程时，于探针启动一次性构建该进程
//     的 ELF 符号表（.symtab/.dynsym + /proc/<pid>/maps，见 usersym.go），
//     解析为 func+0xOFF；表不可读（权限 / strip / 非 ELF）则逐帧回退十六进制，
//     symbolization 字段如实标注，绝不伪造符号；
//   - strip 后无 symtab 但有 GNU Build ID 的文件，按该键在本进程内查外部
//     符号源（debuginfo.go：本地 /usr/lib/debug 的 .build-id 布局优先，
//     debuginfod 需 -profile-debuginfod 显式开启、默认零外呼），命中即以
//     user=debuginfo 进火焰图；未命中保持 raw-address + debuginfo_quality
//     如实降级，绝不伪造符号；
//   - 全机采样（-profile-pid=-1）涉及任意进程，用户态帧保持原始十六进制。
//
// 严格时限（#16 硬要求）：采样时长默认 60s、硬上限 300s，到期自动关闭全部
// perf_event fd（无 BPF program/map 残留）；采样丢失（PERF_RECORD_LOST）
// 与折叠截断计数一并如实上报。
//
// 过滤范围：-profile-pid（指定任务，与 -profile-cgroup 互斥）或
// -profile-cgroup=<路径>（cgroup 子树，perf_event_open 以 PERF_FLAG_PID_CGROUP
// 打开；cgroupfs 不可用时结构化 unsupported 并拒绝采样，绝不静默回退全机）。
//
// 输出：profile.artifact（folded-text 制品，上限 1MiB/4096 行，超出截断并
// 计数）+ profile.pprof（同一聚合的 pprof protobuf 制品，gzip+base64 内嵌，
// 编码见 pprof.go，零新增依赖）。两条记录均上报 artifact_ref、制品字节数、
// 实际采样时长与丢失计数（#16 验收 3 口径）。bpf-event/v1 尚无 profile
// kind（kind 扩展须走 #19 流程），本探针不伪造契约事件。
//
// 降级：perf_event 不可用（权限 perf_event_paranoid >2、缺 CAP_PERFMON、
// 非 Linux）→ 探针 failed + 结构化原因，不影响其余探针。
package profile

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/ksym"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
)

// Name 是探针标识。
const Name = "profile_oncpu"

// Kind 是 On-CPU 采样产出的 bpf-event/v1 契约 kind（#84；unit=count，
// value=本次采样总样本数，artifact_ref 指向 folded 火焰图制品）。
const Kind = "profile.oncpu"

const (
	defaultInterval = 15 * time.Second
	defaultDuration = 60 * time.Second
	// MaxDuration 是采样硬上限（时限自动卸载，不可配置放宽）。
	MaxDuration    = 300 * time.Second
	MaxFreq        = 99
	foldedMaxLines = 4096
	foldedMaxBytes = 1 << 20
	// sampleBufferCap 是采样 channel 容量（溢出计数丢弃）。
	sampleBufferCap = 4096
)

// Sample 是一条 On-CPU 采样的用户态形态（pid/tid + 调用链原始地址）。
// PID 是进程 tgid（perf PERF_SAMPLE_TID 的 pid 字段），全机采样按它分组
// 做用户态符号化（#84）；TID 是线程 id，随样本解析保留用于口径对齐。
type Sample struct {
	PID uint32
	TID uint32
	IPs []uint64
}

// StackSink 抽象采样源（生产实现 perf_event，测试注入假件）。
type StackSink interface {
	// Samples 返回采样流（实现方保证 channel 在 Close 后关闭）。
	Samples() <-chan Sample
	// LostTotal 返回累计丢失样本数（PERF_RECORD_LOST + 环缓冲丢弃）。
	LostTotal() uint64
	// CPUs 返回实际打开的采样 CPU 数。
	CPUs() int
	// Close 关闭全部采样资源（fd/映射；幂等）。
	Close() error
}

// Probe 是 On-CPU 火焰图探针。
type Probe struct {
	em       probes.Emitter
	interval time.Duration
	freq     int
	duration time.Duration
	pid      int    // -1 = 全机
	cgroup   string // cgroup 路径过滤（非空时与 pid>0 互斥）
	agentID  string

	ksyms *ksym.Table
	// usersyms 是目标进程（-profile-pid）的用户态 ELF 符号表；nil = 未启用/
	// 加载失败（逐帧回退十六进制）。Start 时构建一次，此后只读。
	usersyms *userSymTable
	// pidSyms 是全机/cgroup 采样（涉及任意进程）的按 PID 用户态符号化
	// LRU 缓存（#84，上限 256 进程）；单进程模式下为 nil。
	pidSyms *pidSymCache
	// debuginfo 是 Build ID → 外部符号源配置（epic#15 验收②）：New 时从
	// 包级配置快照（SetDebuginfoOptions），测试可直接覆盖。
	debuginfo debuginfoOptions

	mu      sync.Mutex
	sink    StackSink
	closed  bool
	started bool
}

// New 构造探针；freq 归一化到 {19,49,99}；duration 超硬上限收敛到上限。
// pid>0（指定任务）与 cgroup 非空（cgroup 子树）互斥——perf 事件无法同时
// 按任务与 cgroup 过滤，组合非法时 Start 返回结构化错误（不静默取其一）。
func New(em probes.Emitter, interval time.Duration, freq int, duration time.Duration, pid int, cgroup string, agentID string) *Probe {
	if interval <= 0 {
		interval = defaultInterval
	}
	if duration <= 0 {
		duration = defaultDuration
	}
	if duration > MaxDuration {
		duration = MaxDuration
	}
	return &Probe{
		em:        em,
		interval:  interval,
		freq:      normalizeFreq(freq),
		duration:  duration,
		pid:       pid,
		cgroup:    strings.TrimSpace(cgroup),
		agentID:   agentID,
		ksyms:     ksym.Shared(),
		debuginfo: currentDebuginfo(),
	}
}

// normalizeFreq 把采样频率收敛到白名单 {19,49,99}（#16 建议档位，取最近档）。
func normalizeFreq(f int) int {
	legal := []int{19, 49, 99}
	if f <= legal[0] {
		return legal[0]
	}
	for i := 0; i < len(legal)-1; i++ {
		if f <= (legal[i]+legal[i+1])/2 {
			return legal[i]
		}
	}
	return legal[len(legal)-1]
}

// Name 实现 probes.Probe。
func (p *Probe) Name() string { return Name }

// multiProcess 报告本次采样是否覆盖多个进程（全机 -profile-pid=-1 或
// cgroup 子树），需要按样本 PID 做用户态符号化（#84）。
func (p *Probe) multiProcess() bool {
	return p.pid < 0 || p.cgroup != ""
}

// Check 实现 probes.Probe：On-CPU 采样不依赖 BPF/tracepoint（perf_event
// 单独授权体系），可用性在 Start 时以实际打开结果判定。
func (p *Probe) Check(rep features.Report) probes.Decision {
	_ = rep
	return probes.Decision{Enabled: true}
}

// newSystemSampler 由构建标签选择：Linux 用 perf_event，其余平台返回
// 明确 unsupported 错误（绝不伪造采样）。
var newSystemSampler = newPerfSampler

// Start 实现 probes.Probe：打开采样器，限时采样并折叠，到期/ctx 结束自动
// 关闭（无残留），随后发射 profile.artifact。
func (p *Probe) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return fmt.Errorf("profile probe already started")
	}
	p.started = true
	p.mu.Unlock()

	// 过滤范围互斥校验（fail closed：非法组合拒绝采样）。
	if p.pid > 0 && p.cgroup != "" {
		return fmt.Errorf("profile: -profile-pid 与 -profile-cgroup 互斥（perf 事件无法同时按任务与 cgroup 过滤）")
	}

	// 采样上限 = min(配置时长, 硬上限)，并受 ctx 约束。
	runDur := p.duration
	if runDur > MaxDuration {
		runDur = MaxDuration
	}
	runCtx, cancel := context.WithTimeout(ctx, runDur)

	// 用户态符号表（#16 栈符号化 / #84 全机按 PID）：
	//   - 单进程模式（-profile-pid>0）：启动时一次性解析目标进程 maps + ELF，
	//     失败不致命（表保持 nil，逐帧回退十六进制并如实标注 symbolization）；
	//   - 全机/cgroup 多进程模式：按样本 PID 懒加载，LRU 有界（256 进程）缓存，
	//     被删/无权限/strip 同样逐帧回退 raw-address 并如实标注。
	// strip 二进制按 Build ID 查 debuginfo（epic#15 验收②，见 debuginfo.go）。
	if p.multiProcess() {
		p.pidSyms = newPIDSymCache(maxPIDSymTables, p.debuginfo)
	} else if p.pid > 0 {
		p.usersyms, _ = loadUserSymTable(p.pid, p.debuginfo)
	}

	sink, err := newSystemSampler(p.freq, p.pid, p.cgroup)
	if err != nil {
		cancel()
		return fmt.Errorf("perf_event sampler unavailable: %w", err)
	}
	p.mu.Lock()
	p.sink = sink
	p.mu.Unlock()

	go func() {
		defer cancel()
		begin := time.Now()
		folded := p.collect(runCtx, sink, runDur)
		actual := time.Since(begin)
		_ = sink.Close()
		p.mu.Lock()
		p.sink = nil
		p.mu.Unlock()
		p.emit(sink, folded, begin, actual)
	}()
	return nil
}

// collect 排空采样流并折叠；duration 到期 / ctx 结束即停。
func (p *Probe) collect(ctx context.Context, sink StackSink, d time.Duration) map[string]uint64 {
	folded := map[string]uint64{}
	deadline := time.NewTimer(d)
	defer deadline.Stop()
	for {
		select {
		case <-ctx.Done():
			return folded
		case <-deadline.C:
			return folded
		case s, ok := <-sink.Samples():
			if !ok {
				return folded
			}
			folded[p.foldChainForPID(s.PID, s.IPs)]++
		}
	}
}

// canonicalAddr 判断地址是否落在 arm64/x86_64 都合法的地址区间：
// 用户态 [0, 2^48)（arm64 用户空间到 2^48，x86_64 的 <2^47 是其子集）或
// 内核态 ≥ 0xffff8000_0000_0000。两者之间的地址洞（如坏回溯读出的
// 0xffff8000_0000_0000 以下半截值）不可能是代码地址，丢弃而非进火焰图。
func canonicalAddr(ip uint64) bool {
	return ip < 1<<48 || ip >= 0xffff800000000000
}

// maxSymbolOffset 是内核帧与最近 kallsyms 符号的最大合理偏移（256MiB）。
// 内核镜像 + 全部模块 + BPF JIT 都在 kallsyms 内且逐函数相邻，正常偏移是
// KB 级；荒谬偏移（坏帧指针回溯把栈数据当返回地址）说明地址本身是垃圾。
const maxSymbolOffset = 256 << 20

// symbolOffsetSane 检查 "sym+0xOFF" 形式的偏移是否在合理范围内。
// 无偏移（纯符号名）视为合理；解析失败按合理处理（不误杀）。
func symbolOffsetSane(sym string) bool {
	i := strings.LastIndex(sym, "+0x")
	if i < 0 {
		return true
	}
	off, err := strconv.ParseUint(sym[i+3:], 16, 64)
	if err != nil {
		return true
	}
	return off <= maxSymbolOffset
}

// foldChain 把调用链地址序列折叠为一行 folded-text（分号分隔）。
// 用户态帧先查目标进程 ELF 符号表（func+off），再试内核 kallsyms（sym+off），
// 都查不到则输出十六进制原始地址（不伪造符号）；非规范地址帧（坏回溯产物）
// 丢弃。
func (p *Probe) foldChain(ips []uint64) string {
	return p.foldChainWith(p.usersyms, ips, nil)
}

// foldChainForPID 按样本 PID 选择用户态符号表：单进程/测试模式直查
// p.usersyms；全机/cgroup 模式从按 PID 的 LRU 缓存取表（缺失/加载失败 → nil
// 表逐帧回退十六进制，绝不伪造符号）。
func (p *Probe) foldChainForPID(pid uint32, ips []uint64) string {
	if p.pidSyms == nil {
		return p.foldChain(ips)
	}
	if pid == 0 {
		// 内核线程/空闲任务没有用户态映射：不查缓存，仅按内核帧折叠。
		return p.foldChainWith(nil, ips, p.pidSyms)
	}
	tbl := p.pidSyms.get(pid)
	return p.foldChainWith(tbl, ips, p.pidSyms)
}

func (p *Probe) foldChainWith(tbl *userSymTable, ips []uint64, cache *pidSymCache) string {
	if len(ips) == 0 {
		return "(no stack)"
	}
	frames := make([]string, 0, len(ips))
	for _, ip := range ips {
		// 零值/空页地址（坏回溯把 cpu/res 等字段读成帧）与非规范地址一律丢弃。
		if ip < 4096 || !canonicalAddr(ip) {
			continue
		}
		if sym, ok := tbl.Resolve(ip); ok {
			if cache != nil {
				cache.noteUserFrame(true)
			}
			frames = append(frames, sym)
			continue
		}
		sym, ok, err := p.ksyms.Resolve(ip)
		if err == nil && ok && symbolOffsetSane(sym) {
			frames = append(frames, sym)
		} else if err == nil && ok {
			// 内核态地址与最近 kallsyms 符号的偏移荒谬（如 9PB）——地址必为
			// 坏回溯产物而非真实代码地址，丢弃而非渲染成假热点。
			continue
		} else {
			if cache != nil && ip < 1<<48 {
				cache.noteUserFrame(false)
			}
			frames = append(frames, fmt.Sprintf("0x%x", ip))
		}
	}
	if len(frames) == 0 {
		return "(no stack)"
	}
	return strings.Join(frames, ";")
}

// userSym helpers：单进程模式委托给 usersyms（保持既有 symbolization 文本
// 逐字不变）；全机/cgroup 模式委托给按 PID 缓存（如实标注 per-pid 与回退）。
func (p *Probe) symbolizationLabel() string {
	if p.pidSyms != nil {
		return p.pidSyms.symbolizationLabel()
	}
	return p.usersyms.symbolizationLabel()
}

func (p *Probe) buildIDList() []map[string]any {
	if p.pidSyms != nil {
		return p.pidSyms.BuildIDList()
	}
	return p.usersyms.BuildIDList()
}

func (p *Probe) buildIDQuality() (string, string) {
	if p.pidSyms != nil {
		return p.pidSyms.BuildIDQuality()
	}
	return p.usersyms.BuildIDQuality()
}

func (p *Probe) debuginfoSources() []map[string]any {
	if p.pidSyms != nil {
		return p.pidSyms.DebuginfoSources()
	}
	return p.usersyms.DebuginfoSources()
}

func (p *Probe) debuginfoQuality() (string, string) {
	if p.pidSyms != nil {
		return p.pidSyms.DebuginfoQuality()
	}
	return p.usersyms.DebuginfoQuality()
}

// userSymExtraFields 在全机/cgroup 模式附加按 PID 符号化的统计与质量标注
// （单进程模式返回 nil，不改变既有记录字段集）。
func (p *Probe) userSymExtraFields() map[string]any {
	if p.pidSyms == nil {
		return nil
	}
	quality := features.QualityValid
	reason := ""
	label := p.pidSyms.symbolizationLabel()
	if strings.Contains(label, "raw-address") {
		quality = features.QualityUnsupported
		if strings.Contains(label, "per-pid-elf-symtab") || strings.Contains(label, "per-pid-debuginfo") {
			reason = "some sampled processes fell back to raw-address (see user_symbolization stats)"
		} else {
			reason = "no sampled process was symbolized; frames fall back to raw-address (see user_symbolization stats)"
		}
	}
	out := map[string]any{
		"user_symbolization":         p.pidSyms.stats(),
		"user_symbolization_quality": quality,
	}
	if reason != "" {
		out["user_symbolization_reason"] = reason
	}
	return out
}

// emit 发射 profile.artifact（folded-text 制品）与 profile.pprof（pprof
// protobuf 制品）。两条记录都上报 artifact_ref、制品字节数、实际采样时长
// 与丢失计数（#16 验收 3 口径）；截断如实计数，绝不静默丢数据。
func (p *Probe) emit(sink StackSink, folded map[string]uint64, begin time.Time, actual time.Duration) {
	lines := make([]string, 0, len(folded))
	for line := range folded {
		lines = append(lines, line)
	}
	sort.Slice(lines, func(i, j int) bool { return folded[lines[i]] > folded[lines[j]] })

	var (
		truncatedLines int
		totalSamples   uint64
		buf            strings.Builder
	)
	for i, line := range lines {
		totalSamples += folded[line]
		if i < foldedMaxLines && buf.Len()+len(line)+16 <= foldedMaxBytes {
			fmt.Fprintf(&buf, "%s %d\n", line, folded[line])
		} else {
			truncatedLines++
		}
	}
	// #62：GNU Build ID 的索引与质量标注（缺失显式 unsupported，不静默）。
	buildIDQuality, buildIDReason := p.buildIDQuality()
	// epic#15 验收②：Build ID → debuginfo 符号源的质量标注与来源清单。
	debuginfoQuality, debuginfoReason := p.debuginfoQuality()
	artifactRef := fmt.Sprintf("profile-oncpu-%d", time.Now().UnixNano())
	// #84：profile kind 进 bpf-event/v1 契约（unit=count，value=采样样本数，
	// artifact_ref 指向 folded 火焰图制品）；labels 只用固定探针名/频率/符号化标注。
	_ = p.em.EmitEvent(Kind, float64(totalSamples), bpfevent.EventOptions{
		ArtifactRef: artifactRef,
		Labels: map[string]any{
			"probe":         Name,
			"freq_hz":       p.freq,
			"symbolization": p.symbolizationLabel(),
		},
	})
	artifactFields := map[string]any{
		"probe":             Name,
		"agent_id":          p.agentID,
		"artifact_ref":      artifactRef,
		"kind":              "on-cpu",
		"freq_hz":           p.freq,
		"duration_s":        p.duration.Seconds(), // 实际采样时长（受 ctx/信号影响可能短于配置时长，如实上报）。
		"actual_duration_s": actual.Seconds(),
		"pid":               p.pid,
		"cgroup":            p.cgroup,
		"cpus":              sink.CPUs(),
		"samples":           totalSamples,
		"lost":              sink.LostTotal(),
		"folded_lines":      len(lines),
		"truncated_lines":   truncatedLines,
		"symbolization":     p.symbolizationLabel(),
		// #62：GNU Build ID 索引与质量标注（strip 二进制据此关联符号源）。
		"build_ids":        p.buildIDList(),
		"build_id_quality": buildIDQuality,
		"build_id_reason":  buildIDReason,
		// epic#15 验收②：按 Build ID 命中的 debuginfo 来源与降级标注。
		"debuginfo_sources": p.debuginfoSources(),
		"debuginfo_quality": debuginfoQuality,
		"debuginfo_reason":  debuginfoReason,
		"bytes":             buf.Len(),
		"folded":            buf.String(),
	}
	for k, v := range p.userSymExtraFields() {
		artifactFields[k] = v
	}
	_ = p.em.EmitSensorRecord("profile.artifact", artifactFields)
	p.emitPprof(sink, folded, lines, totalSamples, begin, actual)
}

// emitPprof 发射 profile.pprof 制品：同一折叠聚合的手写 protobuf 编码，
// gzip 压缩后 base64 内嵌（JSON Lines 只能承载文本）。编码/压缩失败时
// 发结构化 probe.status 记录，不中断已发出的 folded 制品。
func (p *Probe) emitPprof(sink StackSink, folded map[string]uint64, lines []string, totalSamples uint64, begin time.Time, actual time.Duration) {
	// 入样集合与 folded 制品同口径（count 降序前 foldedMaxLines 条）。
	capped := make(map[string]uint64, foldedMaxLines)
	for i, line := range lines {
		if i >= foldedMaxLines {
			break
		}
		capped[line] = folded[line]
	}
	// #62：Build ID 一并进 comment（pprof 消费方据此关联符号源）与记录字段。
	buildIDs := p.buildIDList()
	buildIDQuality, buildIDReason := p.buildIDQuality()
	// epic#15 验收②：debuginfo 来源与质量标注同口径上报。
	debuginfoSources := p.debuginfoSources()
	debuginfoQuality, debuginfoReason := p.debuginfoQuality()
	comment := "ebpf-sensor profile_oncpu; symbolization: " + p.symbolizationLabel()
	if len(buildIDs) > 0 {
		ids := make([]string, 0, len(buildIDs))
		for _, e := range buildIDs {
			ids = append(ids, fmt.Sprintf("%s=%v", e["path"], e["build_id"]))
		}
		comment += "; build_ids: " + strings.Join(ids, ",")
	}
	if len(debuginfoSources) > 0 {
		srcs := make([]string, 0, len(debuginfoSources))
		for _, e := range debuginfoSources {
			srcs = append(srcs, fmt.Sprintf("%s=%v", e["path"], e["source"]))
		}
		comment += "; debuginfo: " + strings.Join(srcs, ",")
	}
	raw, err := encodePprof(capped, pprofMeta{
		Freq:          p.freq,
		TimeNanos:     begin.UnixNano(),
		DurationNanos: actual.Nanoseconds(),
		SampleCap:     foldedMaxLines,
		Comment:       comment,
	})
	if err != nil {
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe": Name, "phase": "pprof-error", "reason": err.Error(),
		})
		return
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(raw); err != nil {
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe": Name, "phase": "pprof-error", "reason": err.Error(),
		})
		return
	}
	if err := zw.Close(); err != nil {
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe": Name, "phase": "pprof-error", "reason": err.Error(),
		})
		return
	}
	pprofFields := map[string]any{
		"probe":        Name,
		"agent_id":     p.agentID,
		"artifact_ref": fmt.Sprintf("profile-pprof-%d", time.Now().UnixNano()),
		"kind":         "on-cpu",
		"freq_hz":      p.freq,
		"duration_s":   p.duration.Seconds(),
		// pprof 为 gzip+base64 内嵌，bytes 为压缩后制品字节数（验收 3 口径）。
		"actual_duration_s": actual.Seconds(),
		"pid":               p.pid,
		"cgroup":            p.cgroup,
		"cpus":              sink.CPUs(),
		"samples":           totalSamples,
		"lost":              sink.LostTotal(),
		"bytes":             gz.Len(),
		"stacks":            len(capped),
		"truncated_stacks":  len(lines) - len(capped),
		"symbolization":     p.symbolizationLabel(),
		"build_ids":         buildIDs,
		"build_id_quality":  buildIDQuality,
		"build_id_reason":   buildIDReason,
		// epic#15 验收②：debuginfo 来源与降级标注（与 profile.artifact 同口径）。
		"debuginfo_sources": debuginfoSources,
		"debuginfo_quality": debuginfoQuality,
		"debuginfo_reason":  debuginfoReason,
		"pprof":             base64.StdEncoding.EncodeToString(gz.Bytes()),
	}
	for k, v := range p.userSymExtraFields() {
		pprofFields[k] = v
	}
	_ = p.em.EmitSensorRecord("profile.pprof", pprofFields)
}

// Close 实现 probes.Probe（幂等）：关闭采样器（fd 卸载）。
func (p *Probe) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	if p.sink != nil {
		return p.sink.Close()
	}
	return nil
}
