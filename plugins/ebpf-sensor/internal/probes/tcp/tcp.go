// Package tcp 实现 TCP 网络探针（manage-agent#12）。
//
// 挂载 tp_btf/tcp_retransmit_skb、tp_btf/inet_sock_set_state、
// tp_btf/tcp_send_reset、tp_btf/tcp_receive_reset（需要内核 BTF，≥5.5），
// 内核侧聚合重传计数与目的网段前缀桶、建连延迟与 RTT log2 直方图、
// RST 计数与限速五元组快照；用户态按窗口读取清零。
//
// 输出：net.tcp_retrans 契约事件（value=窗口重传次数，count 单位），
// 建连/RTT 直方图、目的网段 Top 与 reset 五元组经 artifact_ref 关联在
// 产物行（record=tcp.histograms）。
//
// 基数保护：目的前缀桶 LRU 1024（v4 /24、v6 /48）；建连起点按 sock 指针
// LRU 8192，关闭即删；reset 快照 LRU 64 + BPF_NOEXIST 去重限速。
// RTT 读内核 tcp_sock.srtt_us（事件驱动采样），不做逐包重算；
// 不读取任何应用层 payload。
//
// 降级路径：无 BPF syscall / tracepoint / BTF → 探针 unsupported（结构化原因，
// 与 features.Plan 同口径）。
package tcp

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/histolog"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
)

//go:generate bash ../../../bpf-generate.sh tcp bpf/tcp_kern.c

// Name 是探针标识（与 features.DefaultRequirements 一致）。
const Name = "tcp_retrans"

// Kind 是本探针产出事件的共享契约 kind（单位 count）。
const Kind = "net.tcp_retrans"

const defaultInterval = 15 * time.Second

// Probe 是 TCP 网络探针。
type Probe struct {
	em       probes.Emitter
	interval time.Duration
	agentID  string
	rep      features.Report
	cri      probes.ContainerEnricher // 可选容器富化（#61，nil = 未启用）

	mu     sync.Mutex
	objs   *tcpObjects
	links  []link.Link
	closed bool
}

// New 构造探针。
func New(em probes.Emitter, interval time.Duration, agentID string) *Probe {
	if interval <= 0 {
		interval = defaultInterval
	}
	return &Probe{em: em, interval: interval, agentID: agentID}
}

// SetContainerEnricher 注入 CRI 容器元数据富化器（#61；Start 前调用）。
func (p *Probe) SetContainerEnricher(e probes.ContainerEnricher) { p.cri = e }

// Name 实现 probes.Probe。
func (p *Probe) Name() string { return Name }

// SpecForBudget 实现 probes.BudgetSpecProvider（#14 map 内存预算核算）。
func (p *Probe) SpecForBudget() (*ebpf.CollectionSpec, error) { return loadTcp() }

// Check 实现 probes.Probe：需要 bpf(2)、tracepoint 程序与内核 BTF（tp_btf +
// CO-RE），不需要事件传输通道。
func (p *Probe) Check(rep features.Report) probes.Decision {
	p.rep = rep
	var reasons []string
	if !rep.Supports(features.CheckBPFSyscall) {
		reasons = append(reasons, features.CheckBPFSyscall+": "+rep.Reason(features.CheckBPFSyscall))
	}
	if !rep.Supports(features.CheckTracepoint) {
		reasons = append(reasons, features.CheckTracepoint+": "+rep.Reason(features.CheckTracepoint))
	}
	if !rep.Supports(features.CheckBTF) {
		reasons = append(reasons, features.CheckBTF+": "+rep.Reason(features.CheckBTF))
	}
	if len(reasons) > 0 {
		return probes.Decision{Enabled: false, Reason: strings.Join(reasons, "; ")}
	}
	return probes.Decision{Enabled: true}
}

// Start 实现 probes.Probe：加载对象并以 tp_btf（raw tracepoint）方式挂载。
func (p *Probe) Start(ctx context.Context) error {
	objs := &tcpObjects{}
	if err := loadTcpObjects(objs, nil); err != nil {
		return fmt.Errorf("load BPF objects: %w", err)
	}
	for _, tp := range []struct {
		attach string
		prog   *ebpf.Program
	}{
		{"tcp_retransmit_skb", objs.TpRetrans},
		{"inet_sock_set_state", objs.TpState},
		{"tcp_send_reset", objs.TpSendReset},
		{"tcp_receive_reset", objs.TpReceiveReset},
	} {
		l, err := link.AttachTracing(link.TracingOptions{
			AttachType: ebpf.AttachTraceRawTp,
			Program:    tp.prog,
		})
		if err != nil {
			_ = objs.Close()
			return fmt.Errorf("attach tp_btf/%s: %w", tp.attach, err)
		}
		p.mu.Lock()
		p.links = append(p.links, l)
		p.mu.Unlock()
	}
	p.mu.Lock()
	p.objs = objs
	p.mu.Unlock()

	go p.run(ctx)
	return nil
}

// Close 实现 probes.Probe：卸载全部 link/program/map（幂等）。
func (p *Probe) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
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
		return fmt.Errorf("close tcp probe: %s", strings.Join(errs, "; "))
	}
	return nil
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

// collect 读取并清零内核聚合状态。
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

	// 计数器。
	var cnt []tcpTcpCounters
	if err := objs.TcpCounters.Lookup(uint32(0), &cnt); err != nil {
		return st, fmt.Errorf("lookup tcp_counters: %w", err)
	}
	st.Counters = aggregateCounters(cnt)
	zero := make([]tcpTcpCounters, len(cnt))
	if err := objs.TcpCounters.Put(uint32(0), zero); err != nil {
		return st, fmt.Errorf("reset tcp_counters: %w", err)
	}

	// 直方图。
	var err error
	if st.ConnectSlots, err = p.readHist(objs.HistConnect); err != nil {
		return st, err
	}
	if st.RttSlots, err = p.readHist(objs.HistRtt); err != nil {
		return st, err
	}

	// 目的前缀桶（percpu LRU：值是每 CPU 切片）。批量查删优先
	// （#52 第二轮），不可用回退逐键。
	var key tcpDestKey
	destDrained, err := probes.DrainBatchPerCPU(objs.DestStats, 0, func(k tcpDestKey, perCPU []uint64) error {
		var sum uint64
		for _, v := range perCPU {
			sum += v
		}
		st.Dests = append(st.Dests, destCount{Key: destKeyFromGenerated(k), Count: sum})
		st.DestKeys = append(st.DestKeys, k)
		return nil
	})
	if err != nil {
		return st, fmt.Errorf("clear dest_stats: %w", err)
	}
	if !destDrained {
		var perCPU []uint64
		iter := objs.DestStats.Iterate()
		for iter.Next(&key, &perCPU) {
			var sum uint64
			for _, v := range perCPU {
				sum += v
			}
			st.Dests = append(st.Dests, destCount{Key: destKeyFromGenerated(key), Count: sum})
			st.DestKeys = append(st.DestKeys, key)
		}
		if err := iter.Err(); err != nil {
			return st, fmt.Errorf("iterate dest_stats: %w", err)
		}
		for _, k := range st.DestKeys {
			if err := objs.DestStats.Delete(k); err != nil && !isKeyNotExist(err) {
				return st, fmt.Errorf("clear dest_stats: %w", err)
			}
		}
	}
	sort.Slice(st.Dests, func(i, j int) bool {
		if st.Dests[i].Count != st.Dests[j].Count {
			return st.Dests[i].Count > st.Dests[j].Count
		}
		return formatDestAddr(st.Dests[i].Key) < formatDestAddr(st.Dests[j].Key)
	})
	if len(st.Dests) > 10 {
		st.Dests = st.Dests[:10]
	}

	// reset 五元组快照（读后清空）。
	var rkey tcpResetKey
	var last uint64
	rit := objs.ResetTuples.Iterate()
	for rit.Next(&rkey, &last) {
		st.Resets = append(st.Resets, resetTuple{Key: resetKeyFromGenerated(rkey), LastNS: last})
		st.ResetKeys = append(st.ResetKeys, rkey)
	}
	if err := rit.Err(); err != nil {
		return st, fmt.Errorf("iterate reset_tuples: %w", err)
	}
	for _, k := range st.ResetKeys {
		if err := objs.ResetTuples.Delete(k); err != nil && !isKeyNotExist(err) {
			return st, fmt.Errorf("clear reset_tuples: %w", err)
		}
	}

	// #61：可归属重传按 tgid 归集 Top-K（读后清空，窗口口径与 counters 一致）。
	if err := p.drainRetransTop(objs, &st); err != nil {
		return st, err
	}
	return st, nil
}

// retransTopK 是 net.tcp_retrans 事件标签/artifact 里重传 Top 的条数上限。
const retransTopK = 5

// drainRetransTop 读取并清零 retrans_by_tgid，产出 Top-K 与归属计数。
// 批量查删优先（#52 口径），不可用回退逐键 Iterate+Delete。
func (p *Probe) drainRetransTop(objs *tcpObjects, st *windowStats) error {
	type entry struct {
		tgid  uint32
		count uint64
	}
	var all []entry
	drained, err := probes.DrainBatch(objs.RetransByTgid, func(k uint32, v uint64) error {
		all = append(all, entry{tgid: k, count: v})
		return nil
	})
	if err != nil {
		return fmt.Errorf("clear retrans_by_tgid: %w", err)
	}
	if !drained {
		var k uint32
		var v uint64
		iter := objs.RetransByTgid.Iterate()
		for iter.Next(&k, &v) {
			all = append(all, entry{tgid: k, count: v})
		}
		if err := iter.Err(); err != nil {
			return fmt.Errorf("iterate retrans_by_tgid: %w", err)
		}
		for _, e := range all {
			if err := objs.RetransByTgid.Delete(e.tgid); err != nil && !isKeyNotExist(err) {
				return fmt.Errorf("clear retrans_by_tgid[%d]: %w", e.tgid, err)
			}
		}
	}
	for _, e := range all {
		st.RetransAttributed += e.count
		st.RetransTop = append(st.RetransTop, tgidCount{Tgid: e.tgid, Count: e.count})
	}
	sort.Slice(st.RetransTop, func(i, j int) bool {
		if st.RetransTop[i].Count != st.RetransTop[j].Count {
			return st.RetransTop[i].Count > st.RetransTop[j].Count
		}
		return st.RetransTop[i].Tgid < st.RetransTop[j].Tgid
	})
	if len(st.RetransTop) > retransTopK {
		st.RetransTop = st.RetransTop[:retransTopK]
	}
	if st.Counters.Retrans > st.RetransAttributed {
		st.RetransUnattributed = st.Counters.Retrans - st.RetransAttributed
	}
	return nil
}

// readHist 读取并清零一个 per-CPU 直方图 map。
func (p *Probe) readHist(m *ebpf.Map) ([]uint64, error) {
	var perCPU []tcpCpuHist
	if err := m.Lookup(uint32(0), &perCPU); err != nil {
		return nil, fmt.Errorf("lookup hist: %w", err)
	}
	out := make([]uint64, histolog.MaxSlots)
	for _, h := range perCPU {
		for i := 0; i < histolog.MaxSlots && i < len(h.Slots); i++ {
			out[i] += h.Slots[i]
		}
	}
	zero := make([]tcpCpuHist, len(perCPU))
	if err := m.Put(uint32(0), zero); err != nil {
		return nil, fmt.Errorf("reset hist: %w", err)
	}
	return out, nil
}

// emitWindow 发射 net.tcp_retrans 事件 + tcp.histograms 产物。
func (p *Probe) emitWindow(st windowStats) error {
	windowS := st.WindowEnd.Sub(st.WindowStart).Seconds()
	if windowS <= 0 {
		windowS = p.interval.Seconds()
	}
	labels := map[string]any{
		"quality":          features.QualityValid,
		"agent_id":         p.agentID,
		"window_start":     st.WindowStart.UTC().Format("2006-01-02T15:04:05Z"),
		"window_end":       st.WindowEnd.UTC().Format("2006-01-02T15:04:05Z"),
		"window_s":         windowS,
		"resets_sent":      st.Counters.ResetsSent,
		"resets_received":  st.Counters.ResetsRecv,
		"reset_tuple_full": st.Counters.ResetTupleFull,
		"connect_ok":       st.Counters.ConnectOk,
		"connect_timeout":  st.Counters.ConnectTimeout,
		"connect_fail":     st.Counters.ConnectFail,
		"connect_no_start": st.Counters.ConnectNoStart,
		"rtt_samples":      st.Counters.RttSamples,
		"connect_samples":  st.Counters.ConnectSamples,
		"dest_prefixes":    len(st.Dests),
		// #61：可归属重传的 Top 进程与归属口径（未归属如实计数，不猜归属）。
		"retrans_attributed":   st.RetransAttributed,
		"retrans_unattributed": st.RetransUnattributed,
	}
	if len(st.RetransTop) > 0 {
		labels["top_pid"] = st.RetransTop[0].Tgid
		labels["top_retrans"] = st.RetransTop[0].Count
		probes.MergeContainerLabels(labels, p.cri, st.RetransTop[0].Tgid)
	}
	// artifact 的 retrans_top 逐条按自己的 tgid 合并容器标签。
	retransTop := retransTopJSON(st.RetransTop)
	for _, e := range retransTop {
		if pid, ok := e["tgid"].(uint32); ok {
			probes.MergeContainerLabels(e, p.cri, pid)
		}
	}
	artifact := map[string]any{
		"probe":        Name,
		"connect_hist": histSummaryOrEmpty(st.ConnectSlots),
		"rtt_hist":     histSummaryOrEmpty(st.RttSlots),
		"dest_top":     destTopJSON(st.Dests),
		"resets":       resetJSON(st.Resets),
		"retrans_top":  retransTop,
	}
	return p.em.EmitEventArtifactBatch(Kind, float64(st.Counters.Retrans),
		bpfevent.EventOptions{Labels: labels}, "tcp.histograms", artifact)
}

// ---- 数据与帮助（纯逻辑，供单测） ----

// windowStats 是一个采集窗口的快照。
type windowStats struct {
	WindowStart, WindowEnd time.Time
	Counters               tcpTcpCounters
	ConnectSlots           []uint64
	RttSlots               []uint64
	Dests                  []destCount
	DestKeys               []tcpDestKey
	Resets                 []resetTuple
	ResetKeys              []tcpResetKey

	// #61：可归属重传的按 tgid Top-K（连接发起者归属，见 tcp_kern.c
	// sock_owner）与归属/未归属计数——未归属（被动 accept 的服务端连接、
	// 探针挂载前已建立的连接、LRU 淘汰）如实计数，绝不猜归属。
	RetransTop         []tgidCount
	RetransAttributed  uint64
	RetransUnattributed uint64
}

// tgidCount 是某 tgid 的窗口重传计数。
type tgidCount struct {
	Tgid  uint32
	Count uint64
}

// destCount 是单目的前缀窗口计数。
type destCount struct {
	Key   destKey
	Count uint64
}

// resetTuple 是限速后的 RST 五元组快照。
type resetTuple struct {
	Key    resetKey
	LastNS uint64
}

// destKey / resetKey 是内核键结构的用户态形态（显式拷贝，便于纯逻辑单测）。
type destKey struct {
	Family uint8
	Addr   [4]uint32
}

type resetKey struct {
	Dir    uint8
	Family uint8
	Sport  uint16
	Dport  uint16
	Saddr  [4]uint32
	Daddr  [4]uint32
}

// destKeyFromGenerated / resetKeyFromGenerated 把 bpf2go 生成的键结构
// （含 HostLayout 标记字段）拷贝为纯数据形态。
func destKeyFromGenerated(k tcpDestKey) destKey {
	return destKey{Family: k.Family, Addr: k.Addr}
}

func resetKeyFromGenerated(k tcpResetKey) resetKey {
	return resetKey{Dir: k.Dir, Family: k.Family, Sport: k.Sport, Dport: k.Dport,
		Saddr: k.Saddr, Daddr: k.Daddr}
}

// aggregateCounters 汇总每 CPU 计数器。
func aggregateCounters(perCPU []tcpTcpCounters) tcpTcpCounters {
	var out tcpTcpCounters
	for _, c := range perCPU {
		out.Retrans += c.Retrans
		out.ResetsSent += c.ResetsSent
		out.ResetsRecv += c.ResetsRecv
		out.ResetTupleFull += c.ResetTupleFull
		out.ConnectOk += c.ConnectOk
		out.ConnectTimeout += c.ConnectTimeout
		out.ConnectFail += c.ConnectFail
		out.ConnectNoStart += c.ConnectNoStart
		out.RttSamples += c.RttSamples
		out.ConnectSamples += c.ConnectSamples
	}
	return out
}

// formatDestAddr 把前缀键渲染为可读地址（v4 点分十进制、v6 十六进制冒分组）。
// 地址字以内核 BE 值的比特形态存储，v4 显示按 MSB→LSB 八位组。
func formatDestAddr(k destKey) string {
	if k.Family == 10 { // AF_INET6
		var parts []string
		for _, w := range k.Addr {
			parts = append(parts, fmt.Sprintf("%04x:%04x", uint32(w>>16)&0xFFFF, w&0xFFFF))
		}
		return strings.Join(parts, ":")
	}
	w := k.Addr[0]
	return fmt.Sprintf("%d.%d.%d.%d/24", uint32(w>>24)&0xFF, uint32(w>>16)&0xFF, uint32(w>>8)&0xFF, w&0xFF)
}

// formatDestKey 是带 family 标签的目的前缀展示。
func formatDestKey(k destKey) string {
	if k.Family == 10 {
		return "inet6 " + formatDestAddr(k) + "/48"
	}
	return "inet " + formatDestAddr(k)
}

// formatTuple 渲染 RST 五元组（含方向）。
func formatTuple(k resetKey) string {
	dir := "send"
	if k.Dir == 1 {
		dir = "recv"
	}
	fam := "inet"
	addrFn := func(w uint32) string {
		return fmt.Sprintf("%d.%d.%d.%d", uint32(w>>24)&0xFF, uint32(w>>16)&0xFF, uint32(w>>8)&0xFF, w&0xFF)
	}
	sa, da := addrFn(k.Saddr[0]), addrFn(k.Daddr[0])
	if k.Family == 10 {
		fam = "inet6"
		hexAddr := func(a [4]uint32) string {
			var parts []string
			for _, w := range a {
				parts = append(parts, fmt.Sprintf("%04x:%04x", uint32(w>>16)&0xFFFF, w&0xFFFF))
			}
			return strings.Join(parts, ":")
		}
		sa, da = hexAddr(k.Saddr), hexAddr(k.Daddr)
	}
	return fmt.Sprintf("%s %s %s:%d > %s:%d", dir, fam, sa, k.Sport, da, k.Dport)
}

// destTopJSON 渲染目的前缀 Top 列表。
func destTopJSON(dsts []destCount) []map[string]any {
	out := make([]map[string]any, 0, len(dsts))
	for _, d := range dsts {
		out = append(out, map[string]any{
			"dest":  formatDestKey(d.Key),
			"count": d.Count,
		})
	}
	return out
}

// retransTopJSON 渲染可归属重传的 tgid Top 列表（#61 容器富化的 pid 维度）。
func retransTopJSON(top []tgidCount) []map[string]any {
	out := make([]map[string]any, 0, len(top))
	for _, t := range top {
		out = append(out, map[string]any{
			"tgid":  t.Tgid,
			"count": t.Count,
		})
	}
	return out
}

// resetJSON 渲染 RST 快照列表。
func resetJSON(rs []resetTuple) []map[string]any {
	out := make([]map[string]any, 0, len(rs))
	for _, r := range rs {
		out = append(out, map[string]any{
			"tuple": formatTuple(r.Key),
		})
	}
	return out
}

// histSummaryOrEmpty 把 slot 计数转为直方图对象（空样本 → null）。
func histSummaryOrEmpty(slots []uint64) map[string]any {
	if histolog.Total(slots) == 0 {
		return nil
	}
	return histolog.HistogramMap(slots)
}

func isKeyNotExist(err error) bool {
	return err == ebpf.ErrKeyNotExist || strings.Contains(err.Error(), "key does not exist")
}
