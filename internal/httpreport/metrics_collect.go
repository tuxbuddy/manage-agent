package httpreport

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/metrics"
)

// NewHostSource 返回主机 /proc 指标的 scrape 取数闭包：与控制面上报的
// Collect 同一实现、独立实例（CPU/网卡差分状态互不影响），scrape 时才执行。
func NewHostSource() func() []metrics.Sample {
	c := &metricsCollector{}
	return func() []metrics.Sample {
		collected := c.Collect()
		out := make([]metrics.Sample, 0, len(collected))
		for _, s := range collected {
			out = append(out, metrics.Sample{Name: s.Metric, Value: s.Value})
		}
		return out
	}
}

type cpuSnapshot struct {
	total uint64
	idle  uint64
}

type netSnapshot struct {
	rx uint64
	tx uint64
}

type metricsCollector struct {
	lastCPU cpuSnapshot
	lastNet netSnapshot
}

// Collect 读取 /proc 采集基础指标；非 Linux 或无 /proc 时返回空。
func (c *metricsCollector) Collect() []MetricSample {
	now := time.Now()
	samples := make([]MetricSample, 0, 12)
	ts := now.Unix()

	if usage, ok := c.cpuUsage(); ok {
		samples = append(samples, MetricSample{Metric: "cpu_usage", Value: usage, TS: ts})
	}
	if load, ok := readLoadAvg(); ok {
		samples = append(samples,
			MetricSample{Metric: "load1", Value: load[0], TS: ts},
			MetricSample{Metric: "load5", Value: load[1], TS: ts},
			MetricSample{Metric: "load15", Value: load[2], TS: ts})
	}
	if total, used, ok := readMemory(); ok {
		samples = append(samples,
			MetricSample{Metric: "mem_total_kb", Value: float64(total), TS: ts},
			MetricSample{Metric: "mem_used_kb", Value: float64(used), TS: ts},
			MetricSample{Metric: "mem_usage", Value: percent(used, total), TS: ts})
	}
	if total, used, ok := readDisk("/"); ok {
		samples = append(samples,
			MetricSample{Metric: "disk_total_kb", Value: float64(total), TS: ts},
			MetricSample{Metric: "disk_used_kb", Value: float64(used), TS: ts},
			MetricSample{Metric: "disk_usage", Value: percent(used, total), TS: ts})
	}
	if net, ok := c.netBytes(); ok {
		samples = append(samples,
			MetricSample{Metric: "net_rx_bytes", Value: float64(net.rx), TS: ts},
			MetricSample{Metric: "net_tx_bytes", Value: float64(net.tx), TS: ts})
	}
	samples = append(samples, MetricSample{Metric: "cpu_count", Value: float64(runtime.NumCPU()), TS: ts})
	// 给每个采样点带上来源标识：一条 agent 记录可能承载多台克隆机的上报，
	// 没有来源标识时下游无法把交织的累计计数器拆回各自的机器。
	if tags := sourceTags(); len(tags) > 0 {
		for i := range samples {
			samples[i].Tags = tags
		}
	}
	return samples
}

func (c *metricsCollector) cpuUsage() (float64, bool) {
	file, err := os.Open("/proc/stat")
	if err != nil {
		return 0, false
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	if !scanner.Scan() {
		return 0, false
	}
	fields := strings.Fields(scanner.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, false
	}
	values := make([]uint64, 0, len(fields)-1)
	for _, field := range fields[1:] {
		value, _ := strconv.ParseUint(field, 10, 64)
		values = append(values, value)
	}
	var total uint64
	for _, value := range values {
		total += value
	}
	idle := values[3]
	if len(values) > 4 {
		idle += values[4] // iowait
	}
	current := cpuSnapshot{total: total, idle: idle}
	previous := c.lastCPU
	c.lastCPU = current
	if previous.total == 0 || total <= previous.total {
		return 0, false
	}
	deltaTotal := total - previous.total
	deltaIdle := idle - previous.idle
	usage := 100 * float64(deltaTotal-deltaIdle) / float64(deltaTotal)
	if usage < 0 {
		usage = 0
	}
	if usage > 100 {
		usage = 100
	}
	return usage, true
}

func (c *metricsCollector) netBytes() (netSnapshot, bool) {
	file, err := os.Open("/proc/net/dev")
	if err != nil {
		return netSnapshot{}, false
	}
	defer file.Close()
	var current netSnapshot
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		current.rx += rx
		current.tx += tx
	}
	c.lastNet = current
	return current, true
}

func readLoadAvg() ([3]float64, bool) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return [3]float64{}, false
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return [3]float64{}, false
	}
	var out [3]float64
	for i := 0; i < 3; i++ {
		out[i], _ = strconv.ParseFloat(fields[i], 64)
	}
	return out, true
}

func readMemory() (totalKB, usedKB uint64, ok bool) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, false
	}
	values := map[string]uint64{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.TrimSuffix(fields[0], ":")
		value, _ := strconv.ParseUint(fields[1], 10, 64)
		values[key] = value
	}
	total := values["MemTotal"]
	if total == 0 {
		return 0, 0, false
	}
	available := values["MemAvailable"]
	if available == 0 {
		available = values["MemFree"] + values["Buffers"] + values["Cached"]
	}
	if available > total {
		available = total
	}
	return total, total - available, true
}

func readDisk(path string) (totalKB, usedKB uint64, ok bool) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, 0, false
	}
	total := stat.Blocks * uint64(stat.Bsize) / 1024
	free := stat.Bavail * uint64(stat.Bsize) / 1024
	if total == 0 {
		return 0, 0, false
	}
	return total, total - free, true
}

func percent(part, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return 100 * float64(part) / float64(total)
}
