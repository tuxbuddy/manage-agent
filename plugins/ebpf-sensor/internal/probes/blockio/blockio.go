// Package blockio 实现块设备 IO 延迟与吞吐探针（manage-agent#11）。
//
// 挂载 block:block_rq_issue / block:block_rq_complete 经典 tracepoint
// （4.19–6.6 entry 布局一致，无 BTF 依赖），内核侧按设备（major:minor）
// 聚合延迟 log2 直方图与读/写吞吐；完成时延超过阈值（默认 100ms，blk_config
// map 下发可配）时经 ringbuf 上报限速慢 IO 事件（每设备令牌桶，容量 5、
// 每秒回填 1）。
//
// 三段定位与 IO 大小分布（#71，语义对齐华佗 blk_iotrace）：
//   - 补挂 block:block_bio_queue（Q，bio 进入块层）与 block:block_getrq
//     （G，为 bio 获得请求）两个可选挂载点，与既有 issue（D）/complete（C）
//     组成四时间戳；段定义 Q2G=G−Q、Q2D=D−Q（进队列→下发，口径与华佗 q2d
//     指标一致）、D2C=C−D，另按最终请求大小产出 IO 大小分布（字节 log2 桶）；
//   - 契约新增 kind：blockio.q2g / blockio.q2d / blockio.d2c（微秒）与
//     blockio.io_size（字节），每设备每窗口一条直方图批次事件；
//   - 降级矩阵（绝不伪造段）：bio_queue 挂载失败 → Q2G/Q2D 停发；getrq
//     挂载失败 → 仅 Q2G 停发（Q2D 只依赖 Q）；单 IO 时间戳缺失 → 该段跳过
//     不计并计数（stage_q_missing / stage_g_missing / stage_order_bad /
//     completes_no_issue 进 blockio.stats），已发射段一律带 stages 标签说明
//     本窗口可用段；issue/complete 挂载失败仍为探针级失败（核心配对）。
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
// 错误与坏盘预警（#44，契约 kind blockio.error，unit=count）：
//   - 按设备聚合 {dev, dev_name, errors, rd_errs, wr_errs, window}，每设备
//     每窗口至多一条事件——错误是"出现即告警"的罕见信号，不按窗口归一化
//     （与延迟直方图语义不同）；每设备令牌桶限速（容量 5、每秒回填 1，
//     与 blockio.slow 同款）防事件风暴，被抑制的条数在 blockio.stats 可观测；
//   - 错误完成按 1MiB 扇区桶聚合（BPF 侧 err_buckets），用户态窗口求和出
//     top-N 作为 blockio.errors 产物行；同一 LBA 区间反复出错（累计 ≥ 阈值）
//     时事件带 hot_bucket 区段标签——盘体劣化的确定性信号；
//   - 明细采样 {sector, error, dir, comm}：BPF 侧每 CPU 16 槽有界环
//     （prandom 选槽覆盖），用户态按窗口过滤后附在产物行（≤16 条）。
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

// KindError 是 #44 坏盘预警事件的共享契约 kind（单位 count，出现即告警）。
const KindError = "blockio.error"

// #71 三段定位与 IO 大小分布的共享契约 kind。
// Q2D 口径 = 进队列→下发驱动（含 Q2G，与华佗 blk_iotrace q2d 指标一致）。
const (
	KindQ2G    = "blockio.q2g"
	KindQ2D    = "blockio.q2d"
	KindD2C    = "blockio.d2c"
	KindIOSize = "blockio.io_size"
)

// qualityDegraded 是 Evidence 契约的降级质量标记：数据可用但配对为近似
// （见包注释 #46 撞键语义），必须与 degraded_reason 同时呈现。
const qualityDegraded = "degraded"

const (
	defaultInterval        = 15 * time.Second
	defaultSlowThresholdUS = 100000 // 100ms
	defaultOrphanTTL       = 5 * time.Minute
)

const (
	// errBucketShift 是 #44 错误扇区桶粒度：sector >> 11 = 1MiB 桶
	// （512B 扇区 × 2048），与 C 侧 err_bucket_key.bucket 一致。
	errBucketShift = 11
	// errBucketTopN 是 blockio.errors 产物行携带的 top-N 桶数。
	errBucketTopN = 8
	// errSampleSlots / errSampleCap 对应 BPF 侧每 CPU 16 槽采样环：
	// 槽数固定，上报条数再按窗口封顶（总 ≤16，防产物行膨胀）。
	errSampleSlots = 16
	errSampleCap   = 16
	// errTokenCap / errTokenRefill 是 blockio.error 每设备令牌桶
	// （与 blockio.slow 同款参数：容量 5、每秒回填 1）。
	errTokenCap    = 5
	errTokenRefill = time.Second
	// errTokenMaxDev 是令牌桶表的设备数上限（设备号变更时淘汰最旧）。
	errTokenMaxDev = 256
	// hotBucketThreshold 是 hot_bucket 标签阈值：同一 1MiB 桶累计出错
	// 达到该值即认定为反复出错的坏区（单窗口偶然一次不告警）。
	hotBucketThreshold = 4
	// errCumBounds限制累计桶表规模：每设备桶数与设备数双上限，
	// 淘汰计数最低的桶/最旧的设备，保证长期运行内存有界。
	errCumBucketsPerDev = 128
	errCumMaxDev        = 128
)

// stageSupport 记录 #71 三段挂载结果（降级矩阵的输入，纯数据供单测）。
// D2C 段依赖的 issue/complete 是探针核心挂载点（失败即 Start 失败），
// 因此 D2C 恒可用；Q2G 依赖 Q∧G，Q2D 只依赖 Q。
type stageSupport struct {
	Q2G bool
	Q2D bool
	D2C bool
}

// stageNames 返回本窗口可用段的稳定列表（事件 stages 标签用）。
func (s stageSupport) stageNames() string {
	var parts []string
	if s.Q2G {
		parts = append(parts, "q2g")
	}
	if s.Q2D {
		parts = append(parts, "q2d")
	}
	if s.D2C {
		parts = append(parts, "d2c")
	}
	return strings.Join(parts, ",")
}

// unsupported 返回缺失段及原因（Start 时经 probe.status 如实上报）。
func (s stageSupport) unsupportedReason() string {
	var parts []string
	if !s.Q2G {
		parts = append(parts, "Q2G（需 block_bio_queue + block_getrq）")
	}
	if !s.Q2D {
		parts = append(parts, "Q2D（需 block_bio_queue）")
	}
	if len(parts) == 0 {
		return ""
	}
	return "挂载缺失停发：" + strings.Join(parts, "、")
}

// Probe 是块设备 IO 延迟探针。
type Probe struct {
	em            probes.Emitter
	interval      time.Duration
	slowThreshold time.Duration
	orphanTTL     time.Duration
	agentID       string
	rep           features.Report
	cri           probes.ContainerEnricher // 可选容器富化（#61，nil = 未启用）
	stages        stageSupport             // #71：三段挂载结果（Start 前为零值）

	devNames   map[uint32]string
	devNamesMu sync.Mutex

	// #44：blockio.error 每设备令牌桶与错误扇区累计桶表（仅 emitWindow
	// 单 goroutine 访问，无需加锁；测试直接调用 emitWindow 同样单线程）。
	errTokens map[uint32]*errTokenBucket
	errCum    map[uint32]map[uint32]uint64

	// #61：慢 IO Top 维度（容器富化的 pid 抓手）——drainEvents 逐条累计
	// (dev,tgid) 计数，emitWindow 快照后清零，取每设备 Top-1 挂到
	// blockio.latency 事件标签上。有界：超 slowTopMax 条只累计已见键
	// （新键丢弃并计数），慢 IO 事件本身另有每设备令牌桶限速。
	slowMu       sync.Mutex
	slowByDevPid map[devPidKey]uint64
	slowTopDrop  uint64

	mu         sync.Mutex
	objs       *blockioObjects
	links      []link.Link
	ringReader *ringbuf.Reader
	closed     bool
}

// slowTopMax 是 (dev,tgid) 累计表的条目上限（基数保护，超出只累计已见键）。
const slowTopMax = 4096

// devPidKey 是慢 IO 累计表的键（按设备分别取 Top-1，与 per-device 事件对齐）。
type devPidKey struct {
	dev  uint32
	tgid uint32
}

// slowTopEntry 是某设备窗口内慢 IO 最多的进程。
type slowTopEntry struct {
	Tgid  uint32
	Count uint64
}

// SetContainerEnricher 注入 CRI 容器元数据富化器（#61；Start 前调用）。
func (p *Probe) SetContainerEnricher(e probes.ContainerEnricher) { p.cri = e }

// observeSlow 累计一条慢 IO 的 (dev,tgid) 计数（drainEvents goroutine 调用）。
func (p *Probe) observeSlow(dev, tgid uint32) {
	p.slowMu.Lock()
	defer p.slowMu.Unlock()
	if p.slowByDevPid == nil {
		p.slowByDevPid = map[devPidKey]uint64{}
	}
	k := devPidKey{dev: dev, tgid: tgid}
	if _, ok := p.slowByDevPid[k]; !ok && len(p.slowByDevPid) >= slowTopMax {
		p.slowTopDrop++
		return
	}
	p.slowByDevPid[k]++
}

// snapshotSlowTop 取出各设备窗口内慢 IO 最多的 tgid 并清空累计（每窗口一次）。
// 平局取 tgid 小者（确定性，便于断言）。
func (p *Probe) snapshotSlowTop() map[uint32]slowTopEntry {
	p.slowMu.Lock()
	defer p.slowMu.Unlock()
	out := map[uint32]slowTopEntry{}
	for k, n := range p.slowByDevPid {
		cur, ok := out[k.dev]
		if !ok || n > cur.Count || (n == cur.Count && k.tgid < cur.Tgid) {
			out[k.dev] = slowTopEntry{Tgid: k.tgid, Count: n}
		}
	}
	p.slowByDevPid = map[devPidKey]uint64{}
	return out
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
		errTokens:     map[uint32]*errTokenBucket{},
		errCum:        map[uint32]map[uint32]uint64{},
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
	// 必备挂载点：issue/complete 是 #11 配对核心，失败即探针失败。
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

	// #71 可选挂载点：bio_queue（Q）与 getrq（G）。任一失败只停发对应段
	//（降级矩阵，见包注释），核心延迟采集照常——绝不因可选段拖垮探针。
	qOK, gOK := false, false
	if l, err := link.Tracepoint("block", "block_bio_queue", objs.TpBlockBioQueue, nil); err == nil {
		p.mu.Lock()
		p.links = append(p.links, l)
		p.mu.Unlock()
		qOK = true
	} else {
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe":  Name,
			"phase":  "degraded",
			"reason": fmt.Sprintf("block:block_bio_queue 不可用（%v）：Q2G/Q2D 段停发，仅采集 D2C 与总延迟", err),
		})
	}
	if l, err := link.Tracepoint("block", "block_getrq", objs.TpBlockGetrq, nil); err == nil {
		p.mu.Lock()
		p.links = append(p.links, l)
		p.mu.Unlock()
		gOK = true
	} else {
		_ = p.em.EmitSensorRecord("probe.status", map[string]any{
			"probe":  Name,
			"phase":  "degraded",
			"reason": fmt.Sprintf("block:block_getrq 不可用（%v）：Q2G 段停发（Q2D 仍可用）", err),
		})
	}
	p.stages = stageSupport{Q2G: qOK && gOK, Q2D: qOK, D2C: true}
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
		fields := p.slowFields(evt)
		// #61：累计 (dev,tgid) 供窗口事件取 Top-1（见 snapshotSlowTop）。
		p.observeSlow(evt.Dev, evt.Tgid)
		_ = p.em.EmitSensorRecord("blockio.slow", fields)
	}
}

// slowFields 构造 blockio.slow 记录字段并合入该 pid 的容器标签（#61；
// 纯逻辑，供单测）。富化器缺席 / pid 未解析 → 一个容器键都不合入。
func (p *Probe) slowFields(evt SlowIOEvent) map[string]any {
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
	probes.MergeContainerLabels(fields, p.cri, evt.Tgid)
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

	// #44：错误扇区桶（percpu hash：窗口求和后清零，累计态在用户态维护）。
	st.ErrBuckets = map[bucketKey]uint64{}
	var bkey blockioErrBucketKey
	var bperCPU []uint64
	var bucketKeys []blockioErrBucketKey
	bIter := objs.ErrBuckets.Iterate()
	for bIter.Next(&bkey, &bperCPU) {
		var sum uint64
		for _, n := range bperCPU {
			sum += n
		}
		st.ErrBuckets[bucketKey{Dev: bkey.Dev, Bucket: bkey.Bucket}] = sum
		bucketKeys = append(bucketKeys, bkey)
	}
	if err := bIter.Err(); err != nil {
		return st, fmt.Errorf("iterate err_buckets: %w", err)
	}
	for _, k := range bucketKeys {
		if err := objs.ErrBuckets.Delete(k); err != nil && !isKeyNotExist(err) {
			return st, fmt.Errorf("clear err_buckets[%d:%d]: %w", k.Dev, k.Bucket, err)
		}
	}

	// #44：错误明细采样（每 CPU 16 槽）——按窗口起点（单调时）过滤，
	// 总数封顶 errSampleCap；st.WindowStart 是墙上时，这里用单调时差近似
	// 窗口起点（15~60s 窗口内 NTP 跳变的影响可忽略，且宁可多取不丢）。
	startMono := uint64(0)
	if mono > uint64(p.interval.Nanoseconds()) {
		startMono = mono - uint64(p.interval.Nanoseconds())
	}
	for k := uint32(0); k < errSampleSlots && len(st.ErrSamples) < errSampleCap; k++ {
		var samples []blockioErrSample
		if err := objs.ErrSamples.Lookup(k, &samples); err != nil {
			return st, fmt.Errorf("lookup err_samples[%d]: %w", k, err)
		}
		for _, s := range samples {
			if s.TsNs == 0 || s.TsNs < startMono {
				continue
			}
			if len(st.ErrSamples) >= errSampleCap {
				break
			}
			dir := "read"
			if s.Dir == 1 {
				dir = "write"
			}
			cb := make([]byte, len(s.Comm))
			for i, v := range s.Comm {
				cb[i] = byte(v)
			}
			st.ErrSamples = append(st.ErrSamples, ErrSample{
				TsNS: s.TsNs, Sector: s.Sector, Dev: s.Dev,
				Error: s.Error, Dir: dir, Comm: commFromBytes(cb),
			})
		}
	}

	cutoff := uint64(0)
	if mono > uint64(p.orphanTTL.Nanoseconds()) {
		cutoff = mono - uint64(p.orphanTTL.Nanoseconds())
	}
	// rq_start（8192 槽）是 blockio 最大的逐键清扫：扫描与删除优先走批量
	// （#52 第二轮，每批一次 bpf(2)），不可用回退原逐键路径。
	var key blockioRqKey
	var val blockioRqStartVal
	sweepDone, err := probes.ScanBatch(objs.RqStart, func(k blockioRqKey, v blockioRqStartVal) error {
		if cutoff > 0 && v.Ts < cutoff {
			st.OrphanKeys = append(st.OrphanKeys, rqKey{Dev: k.Dev, Sector: k.Sector})
		}
		return nil
	})
	if err != nil {
		return st, fmt.Errorf("sweep rq_start: %w", err)
	}
	if !sweepDone {
		// 半途失败的扫描结果与回退全量重扫会重复，先清空。
		st.OrphanKeys = st.OrphanKeys[:0]
		sweep := objs.RqStart.Iterate()
		for sweep.Next(&key, &val) {
			if cutoff > 0 && val.Ts < cutoff {
				st.OrphanKeys = append(st.OrphanKeys, rqKey{Dev: key.Dev, Sector: key.Sector})
			}
		}
		if err := sweep.Err(); err != nil {
			return st, fmt.Errorf("iterate rq_start: %w", err)
		}
	}
	orphans := make([]blockioRqKey, len(st.OrphanKeys))
	for i, k := range st.OrphanKeys {
		orphans[i] = blockioRqKey{Dev: k.Dev, Sector: k.Sector}
	}
	delDone, err := probes.DeleteBatchKeys(objs.RqStart, orphans)
	if err != nil {
		return st, fmt.Errorf("clear orphan rq_start: %w", err)
	}
	if !delDone {
		for _, k := range orphans {
			if err := objs.RqStart.Delete(k); err != nil && !isKeyNotExist(err) {
				return st, fmt.Errorf("clear orphan rq_start: %w", err)
			}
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

	// #44：blockio.error 事件（出现即告警，不按窗口归一化）——每设备
	// 每窗口至多一条，令牌桶限速防风暴；被抑制的条数进 stats 可观测。
	errEmitted, errDropped := p.emitErrorEvents(st, windowS)

	statsFields := map[string]any{
		"probe":                Name,
		"window_start":         st.WindowStart.UTC().Format("2006-01-02T15:04:05Z"),
		"window_end":           st.WindowEnd.UTC().Format("2006-01-02T15:04:05Z"),
		"window_s":             windowS,
		"iops":                 float64(totalIO) / windowS,
		"throughput_bps":       float64(totalBytes) / windowS,
		"issues":               st.Counters.Issues,
		"completes":            st.Counters.Completes,
		"completes_no_start":   st.Counters.CompletesNoStart,
		"key_collisions":       st.Counters.KeyCollisions,
		"rq_full":              st.Counters.RqFull,
		"errors":               st.Counters.Errors,
		"err_bucket_dropped":   st.Counters.ErrBucketDropped,
		"slow_emitted":         st.Counters.SlowEmitted,
		"slow_dropped":         st.Counters.SlowDropped,
		"orphans_cleaned":      st.OrphansCleaned,
		"error_events_emitted": errEmitted,
		"error_events_dropped": errDropped,
		"transport":            string(features.TransportRingbuf),
		// #71：三段可用性与样本/缺失计数（缺失=跳过不计，绝不伪造）。
		"stages":               p.stages.stageNames(),
		"stage_q2g":            st.Counters.StageQ2g,
		"stage_q2d":            st.Counters.StageQ2d,
		"stage_d2c":            st.Counters.StageD2c,
		"stage_q_missing":      st.Counters.StageQ_missing,
		"stage_g_missing":      st.Counters.StageG_missing,
		"stage_order_bad":      st.Counters.StageOrderBad,
		"completes_no_issue":   st.Counters.CompletesNoIssue,
		"size_samples":         st.Counters.SizeSamples,
		"bioq_events":          st.Counters.BioqEvents,
		"bioq_expired":         st.Counters.BioqExpired,
	}
	if r := p.stages.unsupportedReason(); r != "" {
		statsFields["stages_unsupported"] = r
	}
	_ = p.em.EmitSensorRecord("blockio.stats", statsFields)

	// #46：窗口内出现同扇区并发在途撞键 → 该窗口直方图整体显式降级。
	quality := features.QualityValid
	degradedReason := ""
	if st.Counters.KeyCollisions > 0 {
		quality = qualityDegraded
		degradedReason = fmt.Sprintf(
			"同扇区并发在途配对冲突 %d 次：tracepoint 无请求身份，按 (dev,sector) 最先 issue 优先配对，伙伴归属不确定",
			st.Counters.KeyCollisions)
	}

	// #61：取本窗口各设备慢 IO Top-1 进程（drainEvents 逐条累计），挂到
	// blockio.latency 事件标签——设备级聚合由此获得 pid 维度，容器标签
	// 才有落点（未解析则只留 top_pid，不合入容器键）。
	slowTops := p.snapshotSlowTop()

	for _, d := range st.Devs {
		devStr := formatDev(d.Dev)
		// baseLabels 每次返回带窗口上下文的新表（各事件独立，互不串改）。
		baseLabels := func() map[string]any {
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
				// #71：本窗口可用段清单（缺段=挂载降级，见包注释降级矩阵）。
				"stages": p.stages.stageNames(),
			}
			if degradedReason != "" {
				labels["degraded_reason"] = degradedReason
			}
			if t, ok := slowTops[d.Dev]; ok && t.Tgid != 0 {
				labels["top_pid"] = t.Tgid
				labels["top_slow_count"] = t.Count
				probes.MergeContainerLabels(labels, p.cri, t.Tgid)
			}
			return labels
		}

		if histolog.Total(d.Agg.Slots) > 0 {
			histJSON, err := json.Marshal(histolog.HistogramMap(d.Agg.Slots))
			if err != nil {
				return err
			}
			extra := map[string]any{
				"throughput_bps": float64(d.Agg.RdBytes+d.Agg.WrBytes) / windowS,
			}
			if err := p.em.EmitHistogramBatch(Kind, histJSON, bpfevent.EventOptions{Labels: baseLabels()}, extra); err != nil {
				return err
			}
		}

		// #71：三段延迟与 IO 大小分布（未挂载段/零样本不出现在批次里）。
		for _, sb := range stageBatches(p.stages, d.Agg) {
			histJSON, err := json.Marshal(histolog.HistogramMap(sb.slots))
			if err != nil {
				return err
			}
			samples := histolog.Total(sb.slots)
			extra := map[string]any{"stage_samples": samples}
			if sb.kind == KindIOSize {
				extra = map[string]any{"size_samples": samples}
			}
			if err := p.em.EmitHistogramBatch(sb.kind, histJSON, bpfevent.EventOptions{Labels: baseLabels()}, extra); err != nil {
				return err
			}
		}
	}
	return nil
}

// stageBatch 是一个待发射的阶段/大小分布直方图（#71，纯数据供单测）。
type stageBatch struct {
	kind      string
	slots     []uint64
	supported bool
}

// stageBatches 组装本设备本窗口可发射的阶段与大小分布批次（#71 降级矩阵
// 的纯函数形态）：段未挂载（挂载失败，见 Start）或窗口零样本的候选被剔除
// ——绝不发射空直方图，也绝不拿别的段凑数。
// IO 大小分布不依赖额外挂载点（取自完成侧请求大小），恒为可发射候选。
func stageBatches(s stageSupport, agg DevStats) []stageBatch {
	cands := []stageBatch{
		{kind: KindQ2G, slots: agg.Q2GSlots, supported: s.Q2G},
		{kind: KindQ2D, slots: agg.Q2DSlots, supported: s.Q2D},
		{kind: KindD2C, slots: agg.D2CSlots, supported: s.D2C},
		{kind: KindIOSize, slots: agg.SizeSlots, supported: true},
	}
	out := make([]stageBatch, 0, len(cands))
	for _, c := range cands {
		if c.supported && c.slots != nil && histolog.Total(c.slots) > 0 {
			out = append(out, c)
		}
	}
	return out
}

// ---- 数据与帮助（纯逻辑，供单测） ----

// errTokenBucket 是 blockio.error 每设备令牌桶（与 blockio.slow 同款：
// 容量 errTokenCap、每秒回填 1）。
type errTokenBucket struct {
	tokens int
	last   time.Time
}

// takeErrToken 取一枚发射令牌；表满时淘汰最旧设备（设备号变更防泄漏）。
func (p *Probe) takeErrToken(dev uint32, now time.Time) bool {
	b, ok := p.errTokens[dev]
	if !ok {
		if len(p.errTokens) >= errTokenMaxDev {
			for k := range p.errTokens {
				delete(p.errTokens, k)
				break
			}
		}
		p.errTokens[dev] = &errTokenBucket{tokens: errTokenCap - 1, last: now}
		return true
	}
	if now.After(b.last) {
		refill := int(now.Sub(b.last) / errTokenRefill)
		if refill > 0 {
			b.tokens += refill
			if b.tokens > errTokenCap {
				b.tokens = errTokenCap
			}
			b.last = now
		}
	}
	if b.tokens <= 0 {
		return false
	}
	b.tokens--
	return true
}

// addErrCum 把本窗口桶计数并入累计表（每设备桶数/设备数双上限，
// 淘汰计数最低的桶与最旧的设备——长期运行内存有界，宁可丢历史低频桶）。
func (p *Probe) addErrCum(dev uint32, window map[bucketKey]uint64) {
	m, ok := p.errCum[dev]
	if !ok {
		if len(p.errCum) >= errCumMaxDev {
			for k := range p.errCum {
				delete(p.errCum, k)
				break
			}
		}
		m = map[uint32]uint64{}
		p.errCum[dev] = m
	}
	for k, n := range window {
		if k.Dev != dev {
			continue
		}
		if _, exists := m[k.Bucket]; !exists && len(m) >= errCumBucketsPerDev {
			evictLowest(m)
		}
		m[k.Bucket] += n
	}
}

// evictLowest 淘汰计数最低的桶（并列取桶号最小者，行为确定）。
func evictLowest(m map[uint32]uint64) {
	var lowBucket uint32
	var lowCount uint64
	first := true
	for b, n := range m {
		if first || n < lowCount || (n == lowCount && b < lowBucket) {
			lowBucket, lowCount, first = b, n, false
		}
	}
	if !first {
		delete(m, lowBucket)
	}
}

// hotBucketRange 返回设备累计出错最多的桶；其累计次数 ≥ hotBucketThreshold
// 时返回 "起始扇区-结束扇区" 区段标签（同一 LBA 区间反复出错=坏区信号），
// 否则返回空串。
func (p *Probe) hotBucketRange(dev uint32) string {
	m := p.errCum[dev]
	var hot uint32
	var best uint64
	first := true
	for b, n := range m {
		if first || n > best || (n == best && b < hot) {
			hot, best, first = b, n, false
		}
	}
	if first || best < hotBucketThreshold {
		return ""
	}
	start := uint64(hot) << errBucketShift
	end := start + (uint64(1)<<errBucketShift - 1)
	return strconv.FormatUint(start, 10) + "-" + strconv.FormatUint(end, 10)
}

// bucketTopN 返回该设备本窗口出错最多的 top-N 桶（按窗口计数降序，
// 并列按桶号升序），附带扇区区段与累计计数。
func bucketTopN(st windowStats, dev uint32, cum map[uint32]uint64) []map[string]any {
	type entry struct {
		bucket uint32
		count  uint64
	}
	var es []entry
	for k, n := range st.ErrBuckets {
		if k.Dev == dev && n > 0 {
			es = append(es, entry{bucket: k.Bucket, count: n})
		}
	}
	sort.Slice(es, func(i, j int) bool {
		if es[i].count != es[j].count {
			return es[i].count > es[j].count
		}
		return es[i].bucket < es[j].bucket
	})
	if len(es) > errBucketTopN {
		es = es[:errBucketTopN]
	}
	out := make([]map[string]any, 0, len(es))
	for _, e := range es {
		start := uint64(e.bucket) << errBucketShift
		out = append(out, map[string]any{
			"bucket":       e.bucket,
			"start_sector": start,
			"end_sector":   start + (uint64(1)<<errBucketShift - 1),
			"count":        e.count,
			"cumulative":   cum[e.bucket],
		})
	}
	return out
}

// emitErrorEvents 发射本窗口的 blockio.error 事件（每设备至多一条）与
// blockio.errors 产物行（top-N 扇区桶 + 有界明细采样），返回
// (发射数, 令牌桶抑制数)。
func (p *Probe) emitErrorEvents(st windowStats, windowS float64) (emitted, dropped int) {
	for _, d := range st.Devs {
		if d.Agg.Errors == 0 {
			continue
		}
		if !p.takeErrToken(d.Dev, st.WindowEnd) {
			dropped++
			continue
		}
		p.addErrCum(d.Dev, st.ErrBuckets)
		devStr := formatDev(d.Dev)
		labels := map[string]any{
			"quality":      features.QualityValid,
			"agent_id":     p.agentID,
			"dev":          devStr,
			"dev_name":     p.deviceName(d.Dev),
			"errors":       d.Agg.Errors,
			"rd_errs":      d.Agg.RdErrs,
			"wr_errs":      d.Agg.WrErrs,
			"window_start": st.WindowStart.UTC().Format("2006-01-02T15:04:05Z"),
			"window_end":   st.WindowEnd.UTC().Format("2006-01-02T15:04:05Z"),
			"window_s":     windowS,
		}
		if hot := p.hotBucketRange(d.Dev); hot != "" {
			labels["hot_bucket"] = hot
		}
		var samples []map[string]any
		for _, s := range st.ErrSamples {
			if s.Dev != d.Dev {
				continue
			}
			samples = append(samples, map[string]any{
				"sector": s.Sector,
				"error":  s.Error,
				"dir":    s.Dir,
				"comm":   s.Comm,
			})
		}
		artifact := map[string]any{
			"dev":                devStr,
			"dev_name":           p.deviceName(d.Dev),
			"buckets":            bucketTopN(st, d.Dev, p.errCum[d.Dev]),
			"samples":            samples,
			"err_bucket_dropped": st.Counters.ErrBucketDropped,
		}
		if err := p.em.EmitEventArtifactBatch(KindError, float64(d.Agg.Errors),
			bpfevent.EventOptions{Labels: labels}, "blockio.errors", artifact); err != nil {
			_ = p.em.EmitSensorRecord("probe.status", map[string]any{
				"probe": Name, "phase": "emit-error-event", "reason": err.Error(),
			})
			continue
		}
		emitted++
	}
	return emitted, dropped
}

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
	Errors  uint64 // #44：窗口内 error != 0 的完成数
	RdErrs  uint64
	WrErrs  uint64
	// #71：三段延迟与 IO 大小分布的 log2 槽计数（与 Slots 同定义）。
	Q2GSlots []uint64
	Q2DSlots []uint64
	D2CSlots []uint64
	SizeSlots []uint64
}

// ErrSample 是 #44 错误明细采样的用户态形态（与 C 侧 err_sample 对应）。
type ErrSample struct {
	TsNS   uint64
	Sector uint64
	Dev    uint32
	Error  int32 // errno（如 5=EIO）
	Dir    string
	Comm   string
}

// bucketKey 是错误扇区桶键（dev + 1MiB 桶号）。
type bucketKey struct {
	Dev    uint32
	Bucket uint32
}

// windowStats 是一个采集窗口的快照。
type windowStats struct {
	WindowStart, WindowEnd time.Time
	Devs                   []devAgg
	DevKeys                []uint32
	Counters               blockioBlkCounters
	OrphanKeys             []rqKey
	OrphansCleaned         uint64
	ErrBuckets             map[bucketKey]uint64 // #44：窗口内每桶错误数
	ErrSamples             []ErrSample          // #44：窗口内明细采样（≤16）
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
	out.Q2GSlots = make([]uint64, histolog.MaxSlots)
	out.Q2DSlots = make([]uint64, histolog.MaxSlots)
	out.D2CSlots = make([]uint64, histolog.MaxSlots)
	out.SizeSlots = make([]uint64, histolog.MaxSlots)
	for _, c := range perCPU {
		for i := 0; i < histolog.MaxSlots && i < len(c.Slots); i++ {
			out.Slots[i] += c.Slots[i]
		}
		for i := 0; i < histolog.MaxSlots && i < len(c.Q2gSlots); i++ {
			out.Q2GSlots[i] += c.Q2gSlots[i]
			out.Q2DSlots[i] += c.Q2dSlots[i]
			out.D2CSlots[i] += c.D2cSlots[i]
			out.SizeSlots[i] += c.SizeSlots[i]
		}
		out.RdIos += c.RdIos
		out.RdBytes += c.RdBytes
		out.WrIos += c.WrIos
		out.WrBytes += c.WrBytes
		out.Errors += c.Errors
		out.RdErrs += c.RdErrs
		out.WrErrs += c.WrErrs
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
		out.ErrBucketDropped += c.ErrBucketDropped
		out.StageQ2g += c.StageQ2g
		out.StageQ2d += c.StageQ2d
		out.StageD2c += c.StageD2c
		out.StageQ_missing += c.StageQ_missing
		out.StageG_missing += c.StageG_missing
		out.StageOrderBad += c.StageOrderBad
		out.CompletesNoIssue += c.CompletesNoIssue
		out.SizeSamples += c.SizeSamples
		out.BioqEvents += c.BioqEvents
		out.BioqExpired += c.BioqExpired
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
