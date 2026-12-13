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
//   - 全机采样（-profile-pid=-1）涉及任意进程，用户态帧保持原始十六进制。
//
// 严格时限（#16 硬要求）：采样时长默认 60s、硬上限 300s，到期自动关闭全部
// perf_event fd（无 BPF program/map 残留）；采样丢失（PERF_RECORD_LOST）
// 与折叠截断计数一并如实上报。
//
// 输出：profile.artifact 本地记录（folded-text 制品经现有 emit 通道承载，
// 上限 1MiB/4096 行，超出截断并计数）。bpf-event/v1 尚无 profile kind
// （kind 扩展须走 #19 流程），本探针不伪造契约事件。
//
// 降级：perf_event 不可用（权限 perf_event_paranoid >2、缺 CAP_PERFMON、
// 非 Linux）→ 探针 failed + 结构化原因，不影响其余探针。
package profile

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/features"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/ksym"
	"github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor/internal/probes"
)

// Name 是探针标识。
const Name = "profile_oncpu"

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

// Sample 是一条 On-CPU 采样的用户态形态（pid + 调用链原始地址）。
type Sample struct {
	PID uint32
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
	pid      int // -1 = 全机
	agentID  string

	ksyms *ksym.Table
	// usersyms 是目标进程（-profile-pid）的用户态 ELF 符号表；nil = 未启用/
	// 加载失败（逐帧回退十六进制）。Start 时构建一次，此后只读。
	usersyms *userSymTable

	mu      sync.Mutex
	sink    StackSink
	closed  bool
	started bool
}

// New 构造探针；freq 归一化到 {19,49,99}；duration 超硬上限收敛到上限。
func New(em probes.Emitter, interval time.Duration, freq int, duration time.Duration, pid int, agentID string) *Probe {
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
		em:       em,
		interval: interval,
		freq:     normalizeFreq(freq),
		duration: duration,
		pid:      pid,
		agentID:  agentID,
		ksyms:    ksym.New(),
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

	// 采样上限 = min(配置时长, 硬上限)，并受 ctx 约束。
	runDur := p.duration
	if runDur > MaxDuration {
		runDur = MaxDuration
	}
	runCtx, cancel := context.WithTimeout(ctx, runDur)

	// 用户态符号表（#16 栈符号化）：只在 -profile-pid 单进程模式下构建，
	// 启动时一次性完成。读 maps / 解析 ELF 任一失败都不致命——表保持 nil，
	// foldChain 逐帧回退十六进制并在 symbolization 字段如实标注。
	if p.pid > 0 {
		p.usersyms, _ = loadUserSymTable(p.pid)
	}

	sink, err := newSystemSampler(p.freq, p.pid)
	if err != nil {
		cancel()
		return fmt.Errorf("perf_event sampler unavailable: %w", err)
	}
	p.mu.Lock()
	p.sink = sink
	p.mu.Unlock()

	go func() {
		defer cancel()
		folded := p.collect(runCtx, sink, runDur)
		_ = sink.Close()
		p.mu.Lock()
		p.sink = nil
		p.mu.Unlock()
		p.emit(sink, folded)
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
			folded[p.foldChain(s.IPs)]++
		}
	}
}

// foldChain 把调用链地址序列折叠为一行 folded-text（分号分隔）。
// 用户态帧先查目标进程 ELF 符号表（func+off），再试内核 kallsyms（sym+off），
// 都查不到则输出十六进制原始地址（不伪造符号）。
func (p *Probe) foldChain(ips []uint64) string {
	if len(ips) == 0 {
		return "(no stack)"
	}
	frames := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip == 0 {
			continue
		}
		if sym, ok := p.usersyms.Resolve(ip); ok {
			frames = append(frames, sym)
			continue
		}
		sym, ok, err := p.ksyms.Resolve(ip)
		if err == nil && ok {
			frames = append(frames, sym)
		} else {
			frames = append(frames, fmt.Sprintf("0x%x", ip))
		}
	}
	if len(frames) == 0 {
		return "(no stack)"
	}
	return strings.Join(frames, ";")
}

// emit 发射 profile.artifact（folded-text 制品经 emit 通道；截断如实计数）。
func (p *Probe) emit(sink StackSink, folded map[string]uint64) {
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
	_ = p.em.EmitSensorRecord("profile.artifact", map[string]any{
		"probe":           Name,
		"agent_id":        p.agentID,
		"artifact_ref":    fmt.Sprintf("profile-oncpu-%d", time.Now().UnixNano()),
		"kind":            "on-cpu",
		"freq_hz":         p.freq,
		"duration_s":      p.duration.Seconds(),
		"pid":             p.pid,
		"cpus":            sink.CPUs(),
		"samples":         totalSamples,
		"lost":            sink.LostTotal(),
		"folded_lines":    len(lines),
		"truncated_lines": truncatedLines,
		"symbolization":   p.usersyms.symbolizationLabel(),
		"folded":          buf.String(),
	})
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
