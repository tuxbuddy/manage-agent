package metrics

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// 进程自身采样：优先读 /proc/self（无 STW、无 CGO），非 Linux 环境
// （开发机）降级为只输出可移植的 goroutines/uptime。
//
// CPU 使用率需要两次采样差分，因此采样状态被 scrape 采集器与控制面上报
// 共享；窗口 = 相邻两次任意调用的间隔（两者都以 ≥10s 周期触发）。
var (
	procStart   = time.Now()
	procMu      sync.Mutex
	lastProcCPU struct {
		total uint64 // utime+stime（USER_HZ 滴答，Linux 恒为 100）
		at    time.Time
	}
)

// userHZ 是 Linux USER_HZ：内核 utime/stime 的滴答频率，全平台实践恒为 100
// （node_exporter 等同类实现同样按 100 处理，不做 sysconf 探测）。
const userHZ = 100

// procSample 采集 agent 进程自身的资源占用。
// 返回的 Sample 名与控制面上报口径一致（agent_* 前缀）。
func procSample() []Sample {
	out := make([]Sample, 0, 4)
	out = append(out, Sample{Name: "agent_goroutines", Value: float64(runtime.NumGoroutine())})
	out = append(out, Sample{Name: "agent_uptime_seconds", Value: time.Since(procStart).Seconds()})
	if used, ok := procMemUsedBytes(); ok {
		out = append(out, Sample{Name: "agent_mem_used_bytes", Value: float64(used)})
	}
	if pct, ok := procCPUPercent(); ok {
		out = append(out, Sample{Name: "agent_cpu_percent", Value: pct})
	}
	return out
}

// procMemUsedBytes 读 /proc/self/statm 的常驻页（RSS），无 stop-the-world。
func procMemUsedBytes() (uint64, bool) {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0, false
	}
	rssPages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0, false
	}
	return rssPages * uint64(os.Getpagesize()), true
}

// procCPUPercent 按 /proc/self/stat 的 utime+stime 差分计算进程 CPU 使用率
// （相对单核：100 = 占满一个核）。首次调用只建基线，不输出值。
func procCPUPercent() (float64, bool) {
	data, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0, false
	}
	// comm 字段可能含空格与括号：从最后一个 ')' 之后切，取 utime(14)/stime(15)。
	text := string(data)
	idx := strings.LastIndex(text, ")")
	if idx < 0 {
		return 0, false
	}
	fields := strings.Fields(text[idx+1:])
	// 切掉 comm 后，原第 3 个字段（state）起算；utime 是整体第 14 个字段，
	// 即切片下标 14-3=11，stime 为 12。
	if len(fields) < 13 {
		return 0, false
	}
	utime, err1 := strconv.ParseUint(fields[11], 10, 64)
	stime, err2 := strconv.ParseUint(fields[12], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	total := utime + stime
	now := time.Now()

	procMu.Lock()
	defer procMu.Unlock()
	prev := lastProcCPU
	lastProcCPU.total = total
	lastProcCPU.at = now
	if prev.at.IsZero() {
		return 0, false
	}
	elapsed := now.Sub(prev.at).Seconds()
	delta := int64(total) - int64(prev.total)
	if elapsed <= 0 || delta < 0 {
		return 0, false
	}
	pct := 100 * float64(delta) / userHZ / elapsed
	if pct < 0 {
		pct = 0
	}
	return pct, true
}

// SelfSamples 返回 agent 自身健康采样：进程资源 + 已注册 source 的关键
// 自监控量。供控制面上报（control_plane.enable_metrics）复用，让控制台
// 「整机监控」页无需新增链路即可看到 agent 自身状态。
func SelfSamples() []Sample {
	out := procSample()
	_, tel, ob, cmdQ, _, _, _ := readSources()
	if tel != nil {
		s := tel()
		var dropped int64
		for _, reasons := range s.Dropped {
			for _, n := range reasons {
				dropped += n
			}
		}
		out = append(out,
			Sample{Name: "agent_telemetry_dropped_total", Value: float64(dropped)},
			Sample{Name: "agent_telemetry_spool_items", Value: float64(s.SpoolItems)},
			Sample{Name: "agent_telemetry_spool_bytes", Value: float64(s.SpoolBytes)},
		)
	}
	if ob != nil {
		out = append(out, Sample{Name: "agent_outbox_pending", Value: float64(ob().Pending)})
	}
	if cmdQ != nil {
		out = append(out, Sample{Name: "agent_command_queue_depth", Value: float64(cmdQ())})
	}
	return out
}

var (
	descAgentMemUsed = prometheus.NewDesc(Namespace+"_agent_mem_used_bytes",
		"agent 进程常驻内存（RSS，字节）。", nil, nil)
	descAgentCPU = prometheus.NewDesc(Namespace+"_agent_cpu_percent",
		"agent 进程 CPU 使用率（%，相对单核；窗口自上次采样）。", nil, nil)
	descAgentGoroutines = prometheus.NewDesc(Namespace+"_agent_goroutines",
		"agent 进程 goroutine 数。", nil, nil)
	descAgentUptime = prometheus.NewDesc(Namespace+"_agent_uptime_seconds",
		"agent 进程已运行时长（秒）。", nil, nil)
)

// agentSelfCollector 在 scrape 时输出进程自身资源（华佗式：scrape 才采样）。
type agentSelfCollector struct{}

func (c *agentSelfCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descAgentMemUsed
	ch <- descAgentCPU
	ch <- descAgentGoroutines
	ch <- descAgentUptime
}

func (c *agentSelfCollector) Collect(ch chan<- prometheus.Metric) {
	for _, s := range procSample() {
		switch s.Name {
		case "agent_mem_used_bytes":
			ch <- prometheus.MustNewConstMetric(descAgentMemUsed, prometheus.GaugeValue, s.Value)
		case "agent_cpu_percent":
			ch <- prometheus.MustNewConstMetric(descAgentCPU, prometheus.GaugeValue, s.Value)
		case "agent_goroutines":
			ch <- prometheus.MustNewConstMetric(descAgentGoroutines, prometheus.GaugeValue, s.Value)
		case "agent_uptime_seconds":
			ch <- prometheus.MustNewConstMetric(descAgentUptime, prometheus.GaugeValue, s.Value)
		}
	}
}
