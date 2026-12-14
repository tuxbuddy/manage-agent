// Package fs 实现文件系统错误探针（manage-agent#44）。
//
// 挂载 ext4:ext4_error 经典 tracepoint（4.19–6.12 entry 布局逐字段核对
// 一致，无 BTF 依赖），内核侧按设备计数错误并经 ringbuf 上报明细事件
// （function/line/comm，每设备令牌桶限速防风暴）。
//
// 输出（传感器本地记录，非 bpf-event 契约事件）：
//   - fs.error：单条错误明细（dev / dev_name / function / line / comm）；
//   - fs.errors：窗口汇总 + 与 /sys/fs/ext4/<dev>/errors_count 的交叉验证
//     结论（出现即上报，无错误窗口静默）。
//
// 契约边界：fs.* kind 尚未进入 system-monitor 的共享事件命名表（bpf-event/v1），
// 本探针按「本地记录」输出（与 offcpu.stats 同通道），kind 扩展待契约侧
// 决策（#19 流程）后迁移，绝不伪造契约事件。
//
// 交叉验证（仓库「tracepoint + proc/sysfs」模式，参考 tcp_retrans 对
// /proc/net/snmp 的对账）：ext4 自带 /sys/fs/ext4/<dev>/errors_count
// （挂载起累计的错误计数），窗口边界读取求差与 tracepoint 计数比对：
//   - 相等 → quality=valid；
//   - 不等 / sysfs 不可读 / 基线未建立 → quality=degraded + 结构化原因
//     （绝不静默：对不上就是对不上）。
//
// 降级路径：
//   - 内核无 BPF syscall / tracepoint / ringbuf → 探针 unsupported（结构化原因）；
//   - ext4:ext4_error 挂载失败（内核无 ext4 / tracefs 不可用）→ Start 失败，
//     probe.status 带结构化 reason；
//   - sysfs 交叉验证源不可用 → 事件照发但逐设备标 degraded + reason。
package fs

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
)

//go:generate bash ../../../bpf-generate.sh fs bpf/fs_kern.c

// Name 是探针标识（与 features.DefaultRequirements 一致）。
const Name = "fs_ext4"

// qualityDegraded 是 Evidence 契约的降级质量标记：交叉验证对不上/不可用
// 时必须与 degraded_reason 同时呈现。
const qualityDegraded = "degraded"

const defaultInterval = 15 * time.Second

// sysfsExt4Root 是 ext4 自带错误计数的 sysfs 根（按挂载设备分目录）。
const sysfsExt4Root = "/sys/fs/ext4"

// Probe 是文件系统错误探针。
type Probe struct {
	em        probes.Emitter
	interval  time.Duration
	agentID   string
	rep       features.Report
	cri       probes.ContainerEnricher // 可选容器富化（#61，nil = 未启用）
	sysfsPrev map[uint32]uint64        // 上一窗口 errors_count 基线（dev_t → 累计值）
	sysfsOK   bool                     // 是否已成功建立过一次 sysfs 基线

	devNames   map[uint32]string
	devNamesMu sync.Mutex

	// #61：错误明细 tgid 累计（drainEvents 写、emitWindow 读并清零）——
	// fs.errors 窗口记录由此获得 top_pid 维度。有界：超 fsTopMax 只累计已见键。
	errMu      sync.Mutex
	errByTgid  map[uint32]uint64
	errTopDrop uint64

	mu         sync.Mutex
	objs       *fsObjects
	links      []link.Link
	ringReader *ringbuf.Reader
	closed     bool
}

// fsTopMax 是错误 tgid 累计表的条目上限（基数保护）。
const fsTopMax = 4096

// SetContainerEnricher 注入 CRI 容器元数据富化器（#61；Start 前调用）。
func (p *Probe) SetContainerEnricher(e probes.ContainerEnricher) { p.cri = e }

// observeErr 累计一条错误明细的 tgid 计数（drainEvents goroutine 调用）。
func (p *Probe) observeErr(tgid uint32) {
	if tgid == 0 {
		return // 未解析（如 kjournald 上下文读不到）→ 不进 Top，绝不猜
	}
	p.errMu.Lock()
	defer p.errMu.Unlock()
	if p.errByTgid == nil {
		p.errByTgid = map[uint32]uint64{}
	}
	if _, ok := p.errByTgid[tgid]; !ok && len(p.errByTgid) >= fsTopMax {
		p.errTopDrop++
		return
	}
	p.errByTgid[tgid]++
}

// takeErrTop 取出窗口内错误最多的 tgid 并清空累计（每窗口一次）。
// 平局取 tgid 小者（确定性，便于断言）。
func (p *Probe) takeErrTop() (uint32, uint64) {
	p.errMu.Lock()
	defer p.errMu.Unlock()
	var topPid uint32
	var topN uint64
	for tgid, n := range p.errByTgid {
		if topPid == 0 || n > topN || (n == topN && tgid < topPid) {
			topPid, topN = tgid, n
		}
	}
	p.errByTgid = map[uint32]uint64{}
	return topPid, topN
}

// New 构造探针。
func New(em probes.Emitter, interval time.Duration, agentID string) *Probe {
	if interval <= 0 {
		interval = defaultInterval
	}
	return &Probe{
		em:        em,
		interval:  interval,
		agentID:   agentID,
		devNames:  map[uint32]string{},
		sysfsPrev: map[uint32]uint64{},
	}
}

// Name 实现 probes.Probe。
func (p *Probe) Name() string { return Name }

// SpecForBudget 实现 probes.BudgetSpecProvider（#14 map 内存预算核算）。
func (p *Probe) SpecForBudget() (*ebpf.CollectionSpec, error) { return loadFs() }

// Check 实现 probes.Probe：需要 bpf(2)、tracepoint 程序与 ringbuf 事件通道；
// 无需 BTF。决策同时缓存能力报告供 Start 选择实现。
func (p *Probe) Check(rep features.Report) probes.Decision {
	p.rep = rep
	var reasons []string
	if !rep.Supports(features.CheckBPFSyscall) {
		reasons = append(reasons, features.CheckBPFSyscall+": "+rep.Reason(features.CheckBPFSyscall))
	}
	if !rep.Supports(features.CheckTracepoint) {
		reasons = append(reasons, features.CheckTracepoint+": "+rep.Reason(features.CheckTracepoint))
	}
	if !rep.Supports(features.CheckRingbuf) {
		reasons = append(reasons, features.CheckRingbuf+": "+rep.Reason(features.CheckRingbuf))
	}
	if len(reasons) > 0 {
		return probes.Decision{Enabled: false, Reason: strings.Join(reasons, "; ")}
	}
	return probes.Decision{Enabled: true, Transport: features.TransportRingbuf}
}

// Start 实现 probes.Probe：加载对象、挂载 ext4:ext4_error 并启动采集。
func (p *Probe) Start(ctx context.Context) error {
	objs := &fsObjects{}
	if err := loadFsObjects(objs, nil); err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}
	l, err := link.Tracepoint("ext4", "ext4_error", objs.TpExt4Error, nil)
	if err != nil {
		_ = objs.Close()
		return fmt.Errorf("attach ext4:ext4_error: %w", err)
	}
	p.mu.Lock()
	p.objs = objs
	p.links = append(p.links, l)
	p.mu.Unlock()

	rd, err := ringbuf.NewReader(objs.EventsMap)
	if err != nil {
		p.closeAll()
		return fmt.Errorf("ringbuf reader: %w", err)
	}
	p.mu.Lock()
	p.ringReader = rd
	p.mu.Unlock()

	go p.drainEvents(ctx)
	go p.run(ctx)
	return nil
}

// Close 实现 probes.Probe：卸载全部 link/program/map 与事件读取器（幂等）。
func (p *Probe) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	if p.ringReader != nil {
		_ = p.ringReader.Close()
		p.ringReader = nil
	}
	var errs []string
	for _, l := range p.links {
		if err := l.Close(); err != nil {
			errs = append(errs, err.Error())
		}
	}
	p.links = nil
	if p.objs != nil {
		if err := p.objs.Close(); err != nil {
			errs = append(errs, err.Error())
		}
		p.objs = nil
	}
	if len(errs) > 0 {
		return fmt.Errorf("close fs probe: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (p *Probe) closeAll() {
	_ = p.Close()
}

// drainEvents 持续排空错误明细事件流，逐条发射 fs.error 本地记录。
func (p *Probe) drainEvents(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		p.mu.Lock()
		rd := p.ringReader
		p.mu.Unlock()
		if rd == nil {
			return
		}
		rec, err := rd.Read()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			_ = p.em.EmitSensorRecord("probe.status", map[string]any{
				"probe": Name, "phase": "event-read-error", "reason": err.Error(),
			})
			return
		}
		evt, err := decodeErrorEvent(rec.RawSample)
		if err != nil {
			_ = p.em.EmitSensorRecord("probe.status", map[string]any{
				"probe": Name, "phase": "event-decode-error", "reason": err.Error(),
			})
			continue
		}
		// 明细是 tracepoint 原样采样，无配对近似 → quality=valid。
		fields := p.errorFields(evt)
		// #61：累计 tgid 供窗口记录取 Top-1（见 takeErrTop）。
		p.observeErr(evt.Tgid)
		_ = p.em.EmitSensorRecord("fs.error", fields)
	}
}

// errorFields 构造 fs.error 记录字段并合入该 tgid 的容器标签（#61；
// 纯逻辑，供单测）。tgid=0（读不到）或富化器缺席 → 不合入任何容器键。
func (p *Probe) errorFields(evt ErrorEvent) map[string]any {
	fields := map[string]any{
		"probe":       Name,
		"dev":         formatDev(evt.Dev),
		"dev_name":    p.deviceName(evt.Dev),
		"function":    evt.Function,
		"line":        evt.Line,
		"comm":        evt.Comm,
		"tgid":        evt.Tgid,
		"observed_at": bpfevent.NowRFC3339UTC(),
		"quality":     features.QualityValid,
	}
	if evt.Tgid != 0 {
		probes.MergeContainerLabels(fields, p.cri, evt.Tgid)
	}
	return fields
}

// run 是采集主循环。
func (p *Probe) run(ctx context.Context) {
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			st, err := p.collect(now)
			if err != nil {
				_ = p.em.EmitSensorRecord("probe.status", map[string]any{
					"probe": Name, "phase": "collect-error", "reason": err.Error(),
				})
				continue
			}
			if err := p.emitWindow(st); err != nil {
				_ = p.em.EmitSensorRecord("probe.status", map[string]any{
					"probe": Name, "phase": "emit-error", "reason": err.Error(),
				})
			}
		}
	}
}

// collect 读取并清零 per-CPU 错误计数，读取 sysfs errors_count 并与
// 上一窗口基线求差（交叉验证输入）。
func (p *Probe) collect(now time.Time) (windowStats, error) {
	var st windowStats
	st.WindowStart = now.Add(-p.interval)
	st.WindowEnd = now
	st.DevErrs = map[uint32]uint64{}
	st.SysfsDiff = map[uint32]uint64{}
	st.SysfsReset = map[uint32]bool{}

	p.mu.Lock()
	objs := p.objs
	p.mu.Unlock()
	if objs == nil {
		return st, fmt.Errorf("probe not started")
	}

	// 每设备错误计数（percpu hash：窗口求和后清零）。
	var dev uint32
	var perCPU []fsFsDevErr
	keys := []uint32{}
	iter := objs.FsErrDevs.Iterate()
	for iter.Next(&dev, &perCPU) {
		var sum uint64
		for _, c := range perCPU {
			sum += c.Errors
		}
		st.DevErrs[dev] = sum
		keys = append(keys, dev)
	}
	if err := iter.Err(); err != nil {
		return st, fmt.Errorf("iterate fs_err_devs: %w", err)
	}
	for _, k := range keys {
		if err := objs.FsErrDevs.Delete(k); err != nil && !isKeyNotExist(err) {
			return st, fmt.Errorf("clear fs_err_devs[%s]: %w", formatDev(k), err)
		}
	}

	// 全局计数器。
	var cnt []fsFsCounters
	if err := objs.FsCounters.Lookup(uint32(0), &cnt); err != nil {
		return st, fmt.Errorf("lookup fs_counters: %w", err)
	}
	for _, c := range cnt {
		st.Counters.Errors += c.Errors
		st.Counters.Emitted += c.Emitted
		st.Counters.Dropped += c.Dropped
	}
	zero := make([]fsFsCounters, len(cnt))
	if err := objs.FsCounters.Put(uint32(0), zero); err != nil {
		return st, fmt.Errorf("reset fs_counters: %w", err)
	}

	// sysfs 交叉验证源：读取当前累计值，与上一窗口基线求差。
	cur, sysfsErr := readExt4ErrorCounts()
	if sysfsErr != nil {
		st.SysfsErr = sysfsErr.Error()
	}
	st.HadBaseline = p.sysfsOK
	if sysfsErr == nil {
		curDevT := map[uint32]uint64{}
		for name, n := range cur {
			if devT, ok := devNameToDevT(name); ok {
				curDevT[devT] = n
			}
		}
		if p.sysfsOK {
			for devT, curN := range curDevT {
				prevN, ok := p.sysfsPrev[devT]
				if !ok {
					continue // 新设备首见：本窗口无基线，由 reconcile 显式降级
				}
				if curN < prevN {
					st.SysfsReset[devT] = true // 计数回退（重挂载）：重新建基线
					continue
				}
				st.SysfsDiff[devT] = curN - prevN
			}
		}
		p.sysfsPrev = curDevT
		p.sysfsOK = true
	}
	return st, nil
}

// emitWindow 发射窗口汇总 fs.errors（含交叉验证结论）；无错误的窗口静默。
func (p *Probe) emitWindow(st windowStats) error {
	// 上报并集：tracepoint 有错 或 sysfs 增量 > 0 的设备。
	devs := map[uint32]bool{}
	for d, n := range st.DevErrs {
		if n > 0 {
			devs[d] = true
		}
	}
	for d, n := range st.SysfsDiff {
		if n > 0 {
			devs[d] = true
		}
	}
	if len(devs) == 0 {
		return nil
	}
	sorted := make([]uint32, 0, len(devs))
	for d := range devs {
		sorted = append(sorted, d)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	var total uint64
	overall := features.QualityValid
	var reasons []string
	perDev := make([]map[string]any, 0, len(sorted))
	for _, d := range sorted {
		traceErrs := st.DevErrs[d]
		total += traceErrs
		rec := reconcileDev(reconcileInput{
			TraceErrs:  traceErrs,
			SysfsDiff:  st.SysfsDiff[d],
			HasDiff:    hasKey(st.SysfsDiff, d),
			SysfsReset: st.SysfsReset[d],
			BaselineOK: st.HadBaseline,
			SysfsErr:   st.SysfsErr,
		})
		entry := map[string]any{
			"dev":        formatDev(d),
			"dev_name":   p.deviceName(d),
			"errors":     traceErrs,
			"quality":    rec.Quality,
			"sysfs_diff": rec.SysfsDiff,
		}
		if rec.Reason != "" {
			entry["degraded_reason"] = rec.Reason
		}
		perDev = append(perDev, entry)
		if rec.Quality == qualityDegraded {
			overall = qualityDegraded
			reasons = append(reasons, rec.Reason)
		}
	}

	fields := map[string]any{
		"probe":          Name,
		"window_start":   st.WindowStart.UTC().Format("2006-01-02T15:04:05Z"),
		"window_end":     st.WindowEnd.UTC().Format("2006-01-02T15:04:05Z"),
		"errors":         total,
		"dev_count":      len(perDev),
		"quality":        overall,
		"detail_emitted": st.Counters.Emitted,
		"detail_dropped": st.Counters.Dropped,
		"per_dev":        perDev,
	}
	// #61：窗口内错误最多的触发任务 → top_pid 维度（无明细/未解析则缺席，
	// 绝不把宿主进程猜成容器）。
	if topPid, topN := p.takeErrTop(); topPid != 0 {
		fields["top_pid"] = topPid
		fields["top_err_count"] = topN
		probes.MergeContainerLabels(fields, p.cri, topPid)
	}
	if len(reasons) > 0 {
		fields["degraded_reason"] = strings.Join(dedupe(reasons), "; ")
	}
	return p.em.EmitSensorRecord("fs.errors", fields)
}

// ---- 交叉验证（纯逻辑，供单测） ----

// reconcileInput 是单设备交叉验证的输入。
type reconcileInput struct {
	TraceErrs  uint64
	SysfsDiff  uint64
	HasDiff    bool
	SysfsReset bool
	BaselineOK bool
	SysfsErr   string
}

// reconcileVerdict 是单设备交叉验证结论。
type reconcileVerdict struct {
	Quality   string
	Reason    string
	SysfsDiff uint64
}

// reconcileDev 是单设备交叉验证：tracepoint 计数与 sysfs errors_count
// 增量必须一致，任何对不上/无法验证都显式降级（绝不静默）。
func reconcileDev(in reconcileInput) reconcileVerdict {
	out := reconcileVerdict{Quality: features.QualityValid, SysfsDiff: in.SysfsDiff}
	switch {
	case in.SysfsErr != "":
		out.Quality = qualityDegraded
		out.Reason = "sysfs errors_count 不可用，无法交叉验证: " + in.SysfsErr
	case in.SysfsReset:
		out.Quality = qualityDegraded
		out.Reason = "sysfs errors_count 回退（文件系统重挂载？），本窗口跳过交叉验证并重建基线"
	case !in.BaselineOK:
		out.Quality = qualityDegraded
		out.Reason = "sysfs errors_count 基线未建立（首窗口），无法交叉验证"
	case !in.HasDiff:
		out.Quality = qualityDegraded
		out.Reason = "sysfs 无该设备的 errors_count 基线，无法交叉验证"
	case in.SysfsDiff != in.TraceErrs:
		out.Quality = qualityDegraded
		out.Reason = fmt.Sprintf("tracepoint 计数 %d ≠ sysfs errors_count 增量 %d",
			in.TraceErrs, in.SysfsDiff)
	}
	return out
}

func hasKey(m map[uint32]uint64, k uint32) bool {
	_, ok := m[k]
	return ok
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// ---- 数据与帮助（纯逻辑，供单测） ----

// ErrorEvent 是错误明细事件的用户态形态（与 C 侧 fs_error_event 对应）。
type ErrorEvent struct {
	TsNS     uint64
	Dev      uint32
	Line     uint32
	Function string
	Comm     string
	// Tgid 是触发错误的当前任务 tgid（#61 容器富化的 pid 抓手；0 = 未解析）。
	Tgid uint32
}

// errorEventSize 必须与 C 侧 struct fs_error_event 一致
// （ts 8 + dev 4 + line 4 + function 32 + comm 16 + tgid 4 → 68，按 8 对齐 → 72）。
const errorEventSize = 72

// decodeErrorEvent 从事件通道原始样本解码错误明细（host 字节序、固定偏移）。
// 长度不符立即报错——C 结构漂移必须显式暴露，不允许静默错位。
func decodeErrorEvent(raw []byte) (ErrorEvent, error) {
	var out ErrorEvent
	if len(raw) != errorEventSize {
		return out, fmt.Errorf("fs 错误事件样本长度 %d ≠ %d（C 结构漂移？）", len(raw), errorEventSize)
	}
	bo := hostByteOrder()
	out.TsNS = bo.Uint64(raw[0:8])
	out.Dev = bo.Uint32(raw[8:12])
	out.Line = bo.Uint32(raw[12:16])
	out.Function = strFromBytes(raw[16:48])
	out.Comm = strFromBytes(raw[48:64])
	out.Tgid = bo.Uint32(raw[64:68])
	return out, nil
}

// windowStats 是一个采集窗口的快照。
type windowStats struct {
	WindowStart, WindowEnd time.Time
	DevErrs                map[uint32]uint64 // tracepoint 按设备计数（窗口内）
	Counters               fsFsCounters      // 全局 errors/emitted/dropped
	SysfsErr               string            // sysfs 读取失败原因（空=可用）
	HadBaseline            bool              // 本窗口前是否已建立过 sysfs 基线
	SysfsDiff              map[uint32]uint64 // sysfs 累计值窗口增量
	SysfsReset             map[uint32]bool   // 计数回退（重挂载）的设备
}

// readExt4ErrorCounts 读取 /sys/fs/ext4/<dev>/errors_count（ext4 自带的
// 挂载起累计错误计数）。ReadDir 失败（tracefs/sysfs 不可用、非 Linux）
// 返回 error；单个设备目录读不到时跳过该设备（由交叉验证显式降级）。
func readExt4ErrorCounts() (map[string]uint64, error) {
	entries, err := os.ReadDir(sysfsExt4Root)
	if err != nil {
		return nil, err
	}
	out := map[string]uint64{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(sysfsExt4Root, e.Name(), "errors_count"))
		if err != nil {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil {
			continue
		}
		out[e.Name()] = n
	}
	return out, nil
}

// devNameToDevT 把块设备名（/sys/fs/ext4 目录名）解析为内核 dev_t
// （major<<20 | minor，与 formatDev 互逆）；解析失败返回 false。
func devNameToDevT(name string) (uint32, bool) {
	raw, err := os.ReadFile("/sys/class/block/" + name + "/dev")
	if err != nil {
		return 0, false
	}
	parts := strings.Split(strings.TrimSpace(string(raw)), ":")
	if len(parts) != 2 {
		return 0, false
	}
	major, err1 := strconv.ParseUint(parts[0], 10, 32)
	minor, err2 := strconv.ParseUint(parts[1], 10, 32)
	if err1 != nil || err2 != nil || major > 0xFFF || minor > 0xFFFFF {
		return 0, false
	}
	return uint32(major)<<20 | uint32(minor), true
}

// formatDev 按 kernel dev_t 编码（major = dev>>20, minor = dev & 0xFFFFF）
// 输出 "major:minor"（与内核 MAJOR()/MINOR() 宏一致）。
func formatDev(dev uint32) string {
	return strconv.FormatUint(uint64(dev>>20), 10) + ":" + strconv.FormatUint(uint64(dev&0xFFFFF), 10)
}

// deviceName 解析 /sys/dev/block/<maj:min> 为设备名（解析失败回退 maj:min）。
func (p *Probe) deviceName(dev uint32) string {
	p.devNamesMu.Lock()
	name, ok := p.devNames[dev]
	p.devNamesMu.Unlock()
	if ok {
		return name
	}
	name = resolveDevName(dev)
	p.devNamesMu.Lock()
	p.devNames[dev] = name
	p.devNamesMu.Unlock()
	return name
}

// resolveDevName 在 Linux 上经 /sys/dev/block 解析；其他平台返回 maj:min。
func resolveDevName(dev uint32) string {
	majMin := formatDev(dev)
	target, err := os.Readlink("/sys/dev/block/" + majMin)
	if err != nil {
		return majMin
	}
	parts := strings.Split(target, "/")
	return parts[len(parts)-1]
}

// strFromBytes 从原始样本切出字节段转字符串（NUL 截断）。
func strFromBytes(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// hostByteOrder 返回宿主字节序（与 blockio 探针同款判定）。
func hostByteOrder() binary.ByteOrder {
	switch runtime.GOARCH {
	case "amd64", "arm64", "arm", "386", "loong64", "mips64le", "mipsle", "ppc64le", "riscv64":
		return binary.LittleEndian
	default:
		return binary.BigEndian
	}
}

func isKeyNotExist(err error) bool {
	return err == ebpf.ErrKeyNotExist || strings.Contains(err.Error(), "key does not exist")
}
