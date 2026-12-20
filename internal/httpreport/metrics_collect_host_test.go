package httpreport

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/oekit/logx"
)

// 写一组伪造的宿主机 /proc 文件，验证 metrics_host_root 采集路径。
func writeFakeHostProc(t *testing.T, cpuStat string) string {
	t.Helper()
	root := t.TempDir()
	procDir := filepath.Join(root, "proc")
	if err := os.MkdirAll(procDir, 0o755); err != nil {
		t.Fatalf("mkdir proc: %v", err)
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(procDir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	write("stat", cpuStat+"\ncpu0 50 0 100 150 0 0 0 0 0 0\nintr 1\n")
	write("loadavg", "0.42 1.10 2.20 1/77 1234\n")
	write("meminfo", `MemTotal:       2048000 kB
MemFree:         1024000 kB
Buffers:          256000 kB
Cached:           512000 kB
MemAvailable:    1536000 kB
`)
	if err := os.MkdirAll(filepath.Join(procDir, "net"), 0o755); err != nil {
		t.Fatalf("mkdir proc/net: %v", err)
	}
	write("net/dev", `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier
    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0
  eth0: 1000000    1000    0    0    0     0          0         0   500000    800    0    0    0     0       0          0
`)
	return root
}

func TestMetricsCollectorHostRootReadsMountedProc(t *testing.T) {
	// current: total=1000+50+100+400+100=1650，idle=400+100(iowait)=500
	root := writeFakeHostProc(t, "cpu 1000 50 100 400 100 0 0 0 0 0")
	c := &metricsCollector{hostRoot: root}

	// 第一轮：建立 CPU/网卡差分基线（cpu_usage/net 不产出，其余直接可得）。
	first := c.Collect()
	var memTotal, load1 float64
	var haveMem, haveLoad bool
	for _, s := range first {
		switch s.Metric {
		case "mem_total_kb":
			memTotal, haveMem = s.Value, true
		case "load1":
			load1, haveLoad = s.Value, true
		}
	}
	if !haveMem || memTotal != 2048000 {
		t.Fatalf("mem_total_kb from host root wrong: %v (have=%v)", memTotal, haveMem)
	}
	if !haveLoad || load1 != 0.42 {
		t.Fatalf("load1 from host root wrong: %v (have=%v)", load1, haveLoad)
	}

	// 第二轮：差分样本产出（cpu_usage/net_rx/tx）。
	c2 := &metricsCollector{hostRoot: root}
	// 差分基线：Δtotal=1650-1550=100、Δidle=500-450=50 → usage=100*(100-50)/100=50
	c2.lastCPU = cpuSnapshot{total: 1550, idle: 450}
	second := c2.Collect()
	got := map[string]float64{}
	for _, s := range second {
		got[s.Metric] = s.Value
	}
	if v, ok := got["cpu_usage"]; !ok || v != 50 {
		t.Fatalf("cpu_usage from host root wrong: %v (have=%v)", v, ok)
	}
	// net 是累计计数器（速率换算在控制台侧）：eth0 rx=1e6、tx=5e5
	if v, ok := got["net_rx_bytes"]; !ok || v != 1000000 {
		t.Fatalf("net_rx_bytes wrong: %v (have=%v)", v, ok)
	}
	if v, ok := got["net_tx_bytes"]; !ok || v != 500000 {
		t.Fatalf("net_tx_bytes wrong: %v (have=%v)", v, ok)
	}
	// 磁盘走挂载点 statfs（tmpfs 目录本身）：只要能采到数值且非 0。
	if v, ok := got["disk_total_kb"]; !ok || v <= 0 {
		t.Fatalf("disk_total_kb from mount point wrong: %v (have=%v)", v, ok)
	}
}

func TestMetricsCollectorFallbackWhenHostRootMissing(t *testing.T) {
	c := &metricsCollector{hostRoot: filepath.Join(t.TempDir(), "not-exist")}
	for _, s := range c.Collect() {
		switch s.Metric {
		case "mem_total_kb", "load1", "net_rx_bytes":
			t.Fatalf("metric %s should not be collected from missing host root", s.Metric)
		}
	}
	// ValidMetricsHostRoot 非法路径回退容器口径（告警走 Nop logger，不污染输出）。
	if got := ValidMetricsHostRoot("/definitely/not/exist", logx.Nop()); got != "" {
		t.Fatalf("invalid host root should be rejected, got %q", got)
	}
	if got := ValidMetricsHostRoot("", logx.Nop()); got != "" {
		t.Fatalf("empty host root should stay empty, got %q", got)
	}
}
