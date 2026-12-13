// Package blockio 实现块设备 IO 延迟与吞吐探针（manage-agent#11）。
//
// 挂载 block:block_rq_issue / block:block_rq_complete 经典 tracepoint
// （4.19–6.6 entry 布局一致，无 BTF 依赖），内核侧按设备（major:minor）
// 聚合延迟 log2 直方图与读/写吞吐；完成时延超过阈值（默认 100ms，blk_config
// map 下发可配）时经 ringbuf 上报限速慢 IO 事件（每设备令牌桶，容量 5、
// 每秒回填 1）。
//
// 配对正确性（#46）：tracepoint 载荷不含 request 身份，键为 (dev, sector)。
// 同扇区并发在途/重试重发走 keep-earliest（保留最早 issue 快照）并计
// key_collisions；窗口内出现撞键时该窗口直方图事件标 quality=degraded +
// degraded_reason（伙伴归属不确定，绝不静默出错数据），撞键快照消费出的
// 慢 IO 事件同样逐条标 degraded。部分完成/拆分的后续轮计入
// completes_no_start（每条 issue 至多一个直方图样本），详见 C 侧头注释。
//
// 降级路径：
//   - 内核无 BPF syscall / tracepoint → 探针 unsupported（结构化原因）；
//   - ringbuf 不可用（内核 <5.8）→ 探针 unsupported（perfbuf 回退预留为 P1）；
//   - 窗口内 key_collisions > 0 → 直方图 quality=degraded（见上）。
//
// 资源回收：rq_start（(dev,sector) → issue 快照）由完成路径删除 + 用户态
// 孤儿清扫（TTL 默认 5min）；Close 卸载全部 link/program/map。
package blockio

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/histolog"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
)

//go:generate bash ../../../bpf-generate.sh blockio bpf/blockio_kern.c

// Name 是探针标识（与 features.DefaultRequirements 一致）。
const Name = "blockio_latency"

// Kind 是本探针产出事件的共享契约 kind（单位微秒）。
const Kind = "blockio.latency"

// qualityDegraded 是 Evidence 契约的降级质量标记：数据可用但配对为近似
// （见包注释 #46 撞键语义），必须与 degraded_reason 同时呈现。
const qualityDegraded = "degraded"

const (
	defaultInterval        = 15 * time.Second
	defaultSlowThresholdUS = 100000 // 100ms
	defaultOrphanTTL       = 5 * time.Minute
)

// Probe 是块设备 IO 延迟探针。
type Probe struct {
	em            probes.Emitter
	interval      time.Duration
	slowThreshold time.Duration
	orphanTTL     time.Duration
	agentID       string
	rep           features.Report

	devNames   map[uint32]string
	devNamesMu sync.Mutex

	mu         sync.Mutex
	objs       *blockioObjects
	links      []link.Link
	ringReader *ringbuf.Reader
	closed     bool
}

// New 构造探针；slowThreshold 为慢 IO 阈值（<=0 取默认 100ms）。
func New(em probes.Emitter, interval, slowThreshold time.Duration, agentID string) *Probe {
	if interval <= 0 {
		interval = defaultInterval
	}
	if slowThreshold <= 0 {
		slowThreshold = defaultSlowThresholdUS
	}
	return &Probe{
		em:            em,
		interval:      interval,
		slowThreshold: slowThreshold,
		orphanTTL:     defaultOrphanTTL,
		agentID:       agentID,
		devNames:      map[uint32]string{},
	}
}

// Name 实现 probes.Probe。
func (p *Probe) Name() string { return Name }

// SpecForBudget 实现 probes.BudgetSpecProvider（#14 map 内存预算核算）。
func (p *Probe) SpecForBudget() (*ebpf.CollectionSpec, error) { return loadBlockio() }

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
		reasons = append(reasons,
			features.CheckRingbuf+": "+rep.Reason(features.CheckRingbuf))
	}
	if len(reasons) > 0 {
		return probes.Decision{Enabled: false, Reason: strings.Join(reasons, "; ")}
	}
	return probes.Decision{Enabled: true, Transport: features.TransportRingbuf}
}

// Start 实现 probes.Probe：加载对象、写入慢 IO 阈值、挂载 tracepoint 并启动采集。
func (p *Probe) Start(ctx context.Context) error {
	objs := &blockioObjects{}
	if err := loadBlockioObjects(objs, nil); err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}
	if err := objs.BlkConfig.Put(uint32(0), uint32(p.slowThreshold.Microseconds())); err != nil {
		_ = objs.Close()
		return fmt.Errorf("set blk_config: %w", err)
	}
	for _, tp := range []struct {
		group, name string
		prog        *ebpf.Program
	}{
		{"block", "block_rq_issue", objs.TpBlockRqIssue},
		{"block", "block_rq_complete", objs.TpBlockRqComplete},
	} {
		l, err := link.Tracepoint(tp.group, tp.name, tp.prog, nil)
		if err != nil {
			_ = objs.Close()
			return fmt.Errorf("attach %s:%s: %w", tp.group, tp.name, err)
		}
		p.mu.Lock()
		p.links = append(p.links, l)
		p.mu.Unlock()
	}
	rd, err := ringbuf.NewReader(objs.EventsMap)
	if err != nil {
		p.closeAll()
		return fmt.Errorf("ringbuf reader: %w", err)
	}
	p.mu.Lock()
	p.objs = objs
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
		// 关闭读取器以唤醒阻塞的 Read。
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
		return fmt.Errorf("close blockio probe: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (p *Probe) closeAll() {
	_ = p.Close()
}

// drainEvents 持续排空慢 IO 事件流（限速后仍可能较高频，单独 goroutine）。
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
		evt, err := decodeSlowIO(rec.RawSample)
		if err != nil {
			_ = p.em.EmitSensorRecord("probe.status", map[string]any{
				"probe": Name, "phase": "event-decode-error", "reason": err.Error(),
			})
			continue
		}
		dir := "read"
		if evt.Dir == 1 {
			dir = "write"
		}
		// #46：撞键快照消费的慢 IO 事件逐条显式降级（伙伴归属不确定）。
		quality := features.QualityValid
		var reason string
		if evt.Contended != 0 {
			quality = qualityDegraded
			reason = "同扇区并发在途配对冲突：请求身份不可区分，该延迟配对为近似"
		}
		fields := map[string]any{
			"probe":       Name,
			"dev":         formatDev(evt.Dev),
			"dev_name":    p.deviceName(evt.Dev),
			"delta_us":    evt.DeltaUS,
			"bytes":       evt.Bytes,
			"dir":         dir,
			"pid":         evt.Tgid,
			"comm":        evt.Comm,
			"observed_at": bpfevent.NowRFC3339UTC(),
			"quality":     quality,
		}
		if reason != "" {
			fields["degraded_reason"] = reason
		}
		_ = p.em.EmitSensorRecord("blockio.slow", fields)
	}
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

// collect 读取并清零 per-CPU 聚合与计数器，清扫孤儿 issue 快照。
func (p *Probe) collect(now time.Time) (windowStats, error) {
	var st windowStats
	st.WindowStart = now.Add(-p.interval)
	st.WindowEnd = now

	p.mu.Lock()
	objs := p.objs
	p.mu.Unlock()
	if objs == nil {
		return st, fmt.Errorf("probe not started")
	}

	// 每设备聚合（percpu hash：值为每 CPU 切片）。
	var dev uint32
	var perCPU []blockioDevAgg
	iter := objs.DevStats.Iterate()
	for iter.Next(&dev, &perCPU) {
		st.Devs = append(st.Devs, devAgg{Dev: dev, Agg: aggregateDev(perCPU)})
		st.DevKeys = append(st.DevKeys, dev)
	}
	if err := iter.Err(); err != nil {
		return st, fmt.Errorf("iterate dev_stats: %w", err)
	}
	for _, k := range st.DevKeys {
		if err := objs.DevStats.Delete(k); err != nil && !isKeyNotExist(err) {
			return st, fmt.Errorf("clear dev_stats[%s]: %w", formatDev(k), err)
		}
	}
	sort.Slice(st.Devs, func(i, j int) bool { return st.Devs[i].Dev < st.Devs[j].Dev })

	// 全局计数器。
	var cnt []blockioBlkCounters
	if err := objs.BlkCounters.Lookup(uint32(0), &cnt); err != nil {
		return st, fmt.Errorf("lookup blk_counters: %w", err)
	}
	st.Counters = aggregateCounters(cnt)
	zero := make([]blockioBlkCounters, len(cnt))
	if err := objs.BlkCounters.Put(uint32(0), zero); err != nil {
		return st, fmt.Errorf("reset blk_counters: %w", err)
	}

	// 孤儿 issue 快照清扫（TTL）。
	mono, err := kernelMonotonicNS()
	if err != nil {
		return st, fmt.Errorf("read CLOCK_MONOTONIC: %w", err)
	}
	cutoff := uint64(0)
	if mono > uint64(p.orphanTTL.Nanoseconds()) {
		cutoff = mono - uint64(p.orphanTTL.Nanoseconds())
	}
	var key blockioRqKey
	var val blockioRqStartVal
	sweep := objs.RqStart.Iterate()
	for sweep.Next(&key, &val) {
		if cutoff > 0 && val.Ts < cutoff {
			st.OrphanKeys = append(st.OrphanKeys, rqKey{Dev: key.Dev, Sector: key.Sector})
		}
	}
	if err := sweep.Err(); err != nil {
		return st, fmt.Errorf("iterate rq_start: %w", err)
	}
	for _, k := range st.OrphanKeys {
		if err := objs.RqStart.Delete(blockioRqKey{Dev: k.Dev, Sector: k.Sector}); err != nil && !isKeyNotExist(err) {
			return st, fmt.Errorf("clear orphan rq_start: %w", err)
		}
	}
	st.OrphansCleaned = uint64(len(st.OrphanKeys))
	return st, nil
}

// emitWindow 按设备发射 blockio.latency 直方图批次事件与统计本地记录。
func (p *Probe) emitWindow(st windowStats) error {
	windowS := st.WindowEnd.Sub(st.WindowStart).Seconds()
	if windowS <= 0 {
		windowS = p.interval.Seconds()
	}

	var totalIO, totalBytes uint64
	for _, d := range st.Devs {
		totalIO += d.Agg.RdIos + d.Agg.WrIos
		totalBytes += d.Agg.RdBytes + d.Agg.WrBytes
	}

	_ = p.em.EmitSensorRecord("blockio.stats", map[string]any{
		"probe":              Name,
		"window_start":       st.WindowStart.UTC().Format("2006-01-02T15:04:05Z"),
		"window_end":         st.WindowEnd.UTC().Format("2006-01-02T15:04:05Z"),
		"window_s":           windowS,
		"iops":               float64(totalIO) / windowS,
		"throughput_bps":     float64(totalBytes) / windowS,
		"issues":             st.Counters.Issues,
		"completes":          st.Counters.Completes,
		"completes_no_start": st.Counters.CompletesNoStart,
		"key_collisions":     st.Counters.KeyCollisions,
		"rq_full":            st.Counters.RqFull,
		"errors":             st.Counters.Errors,
		"slow_emitted":       st.Counters.SlowEmitted,
		"slow_dropped":       st.Counters.SlowDropped,
		"orphans_cleaned":    st.OrphansCleaned,
		"transport":          string(features.TransportRingbuf),
	})

	// #46：窗口内出现同扇区并发在途撞键 → 该窗口直方图整体显式降级。
	quality := features.QualityValid
	degradedReason := ""
	if st.Counters.KeyCollisions > 0 {
		quality = qualityDegraded
		degradedReason = fmt.Sprintf(
			"同扇区并发在途配对冲突 %d 次：tracepoint 无请求身份，按 (dev,sector) 最先 issue 优先配对，伙伴归属不确定",
			st.Counters.KeyCollisions)
	}

	for _, d := range st.Devs {
		if histolog.Total(d.Agg.Slots) == 0 {
			continue
		}
		histJSON, err := json.Marshal(histolog.HistogramMap(d.Agg.Slots))
		if err != nil {
			return err
		}
		devStr := formatDev(d.Dev)
		labels := map[string]any{
			"quality":      quality,
			"agent_id":     p.agentID,
			"dev":          devStr,
			"dev_name":     p.deviceName(d.Dev),
			"window_start": st.WindowStart.UTC().Format("2006-01-02T15:04:05Z"),
			"window_end":   st.WindowEnd.UTC().Format("2006-01-02T15:04:05Z"),
			"window_s":     windowS,
			"iops":         float64(d.Agg.RdIos+d.Agg.WrIos) / windowS,
			"rd_ios":       d.Agg.RdIos,
			"wr_ios":       d.Agg.WrIos,
			"rd_bytes":     d.Agg.RdBytes,
			"wr_bytes":     d.Agg.WrBytes,
		}
		if degradedReason != "" {
			labels["degraded_reason"] = degradedReason
		}
		extra := map[string]any{
			"throughput_bps": float64(d.Agg.RdBytes+d.Agg.WrBytes) / windowS,
		}
		if err := p.em.EmitHistogramBatch(Kind, histJSON, bpfevent.EventOptions{Labels: labels}, extra); err != nil {
			return err
		}
	}
	return nil
}

// ---- 数据与帮助（纯逻辑，供单测） ----

// SlowIOEvent 是慢 IO 事件的用户态形态（与 C 侧 blk_slow_io_event 对应）。
type SlowIOEvent struct {
	TsNS      uint64
	Dev       uint32
	Bytes     uint32
	DeltaUS   uint32
	Tgid      uint32
	Dir       uint8 // 1=写
	Contended uint8 // 1=撞键快照消费（伙伴归属不确定 → quality=degraded）
	Comm      string
}

// slowIOEventSize 必须与 C 侧 struct blk_slow_io_event 一致
// （ts 8 + dev 4 + bytes 4 + delta_us 4 + tgid 4 + dir 1 + contended 1 + comm 16 → 对齐 48）。
const slowIOEventSize = 48

// decodeSlowIO 从事件通道原始样本解码慢 IO 事件（host 字节序、固定偏移）。
// 长度不符立即报错——C 结构漂移必须显式暴露，不允许静默错位。
func decodeSlowIO(raw []byte) (SlowIOEvent, error) {
	var out SlowIOEvent
	if len(raw) != slowIOEventSize {
		return out, fmt.Errorf("慢 IO 事件样本长度 %d ≠ %d（C 结构漂移？）", len(raw), slowIOEventSize)
	}
	bo := hostByteOrder()
	out.TsNS = bo.Uint64(raw[0:8])
	out.Dev = bo.Uint32(raw[8:12])
	out.Bytes = bo.Uint32(raw[12:16])
	out.DeltaUS = bo.Uint32(raw[16:20])
	out.Tgid = bo.Uint32(raw[20:24])
	out.Dir = raw[24]
	out.Contended = raw[25]
	out.Comm = commFromBytes(raw[26:42])
	return out, nil
}

// devAgg 是单设备窗口聚合。
type devAgg struct {
	Dev uint32
	Agg DevStats
}

// DevStats 是内核 dev_agg 的用户态形态。
type DevStats struct {
	Slots   []uint64
	RdIos   uint64
	RdBytes uint64
	WrIos   uint64
	WrBytes uint64
}

// windowStats 是一个采集窗口的快照。
type windowStats struct {
	WindowStart, WindowEnd time.Time
	Devs                   []devAgg
	DevKeys                []uint32
	Counters               blockioBlkCounters
	OrphanKeys             []rqKey
	OrphansCleaned         uint64
}

// rqKey 是 (dev, sector) 配对键的形态。
type rqKey struct {
	Dev    uint32
	Sector uint64
}

// aggregateDev 汇总单设备每 CPU 聚合。
func aggregateDev(perCPU []blockioDevAgg) DevStats {
	var out DevStats
	out.Slots = make([]uint64, histolog.MaxSlots)
	for _, c := range perCPU {
		for i := 0; i < histolog.MaxSlots && i < len(c.Slots); i++ {
			out.Slots[i] += c.Slots[i]
		}
		out.RdIos += c.RdIos
		out.RdBytes += c.RdBytes
		out.WrIos += c.WrIos
		out.WrBytes += c.WrBytes
	}
	return out
}

// aggregateCounters 汇总全局每 CPU 计数器。
func aggregateCounters(perCPU []blockioBlkCounters) blockioBlkCounters {
	var out blockioBlkCounters
	for _, c := range perCPU {
		out.Issues += c.Issues
		out.Completes += c.Completes
		out.CompletesNoStart += c.CompletesNoStart
		out.RqFull += c.RqFull
		out.SlowEmitted += c.SlowEmitted
		out.SlowDropped += c.SlowDropped
		out.Errors += c.Errors
		out.KeyCollisions += c.KeyCollisions
	}
	return out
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

// commFromBytes 从原始样本切出的 comm 字节段转字符串（NUL 截断）。
func commFromBytes(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// hostByteOrder 返回宿主字节序。
func hostByteOrder() binary.ByteOrder {
	switch runtime.GOARCH {
	case "amd64", "arm64", "arm", "386", "loong64", "mips64le", "mipsle", "ppc64le", "riscv64":
		return binary.LittleEndian
	default:
		return binary.BigEndian
	}
}

// kernelMonotonicNS 读取内核 CLOCK_MONOTONIC（与 bpf_ktime_get_ns 同源）。
func kernelMonotonicNS() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec), nil
}

func isKeyNotExist(err error) bool {
	return err == ebpf.ErrKeyNotExist || strings.Contains(err.Error(), "key does not exist")
}
