package container

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// writeFile 建目录并写 fixture 文件（单测公共助手）。
func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// cpuStatText 拼 cpu.stat 内容（v2 四键 / v1 三键由调用方裁剪）。
func cpuStatText(usage, periods, throttled, throttledUS uint64, withUsage bool) string {
	out := ""
	if withUsage {
		out += "usage_usec " + strconv.FormatUint(usage, 10) + "\n"
	}
	return out + "nr_periods " + strconv.FormatUint(periods, 10) +
		"\nnr_throttled " + strconv.FormatUint(throttled, 10) +
		"\nthrottled_usec " + strconv.FormatUint(throttledUS, 10) + "\n"
}

// TestCPUStatParse_V2AndV1：v2 四键齐备 → HasUsage+HasThrottle；v1 三键
// 只有节流（usage 缺席绝不伪造）。
func TestCPUStatParse_V2AndV1(t *testing.T) {
	s, ok := cpuStatParse(cpuStatText(1000, 10, 2, 500, true))
	if !ok || !s.HasUsage || !s.HasThrottle {
		t.Fatalf("v2 解析 = %+v ok=%v", s, ok)
	}
	if s.UsageUSec != 1000 || s.Periods != 10 || s.Throttled != 2 || s.ThrottledUSec != 500 {
		t.Fatalf("v2 值 = %+v", s)
	}

	s, ok = cpuStatParse(cpuStatText(0, 10, 2, 500, false))
	if !ok || s.HasUsage || !s.HasThrottle {
		t.Fatalf("v1 解析 = %+v ok=%v", s, ok)
	}

	// 缺键 → 三键不齐 → HasThrottle=false；全缺 → ok=false。
	s, ok = cpuStatParse("nr_periods 10\n")
	if ok || s.HasThrottle {
		t.Fatalf("缺键不应算有效样本: %+v ok=%v", s, ok)
	}
}

// TestReadCPUSample_V2：cpu.stat + cpu.max（配额 0.5 核）。
func TestReadCPUSample_V2(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "cpu.stat"), cpuStatText(2000, 20, 4, 900, true))
	writeFile(t, filepath.Join(dir, "cpu.max"), "50000 100000\n")
	s := readCPUSample(dir)
	if s == nil || !s.HasUsage || !s.HasThrottle || s.UsageUSec != 2000 {
		t.Fatalf("v2 样本 = %+v", s)
	}
	if s.Cores != 0.5 {
		t.Fatalf("Cores = %v, want 0.5", s.Cores)
	}

	// cpu.max = "max …" → 无配额（0）。
	writeFile(t, filepath.Join(dir, "cpu.max"), "max 100000\n")
	if s := readCPUSample(dir); s == nil || s.Cores != 0 {
		t.Fatalf("无配额 Cores = %+v", s)
	}
}

// TestReadCPUSample_V1：cpuacct.usage（纳秒→微秒）+ 三键 cpu.stat + cfs 配额。
func TestReadCPUSample_V1(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "cpu.stat"), cpuStatText(0, 30, 6, 1200, false))
	writeFile(t, filepath.Join(dir, "cpuacct.usage"), "2500000\n") // 2500ms
	writeFile(t, filepath.Join(dir, "cpu.cfs_quota_us"), "200000\n")
	writeFile(t, filepath.Join(dir, "cpu.cfs_period_us"), "100000\n")
	s := readCPUSample(dir)
	if s == nil || !s.HasUsage || s.UsageUSec != 2500 {
		t.Fatalf("v1 样本 = %+v", s)
	}
	if !s.HasThrottle || s.Throttled != 6 {
		t.Fatalf("v1 节流 = %+v", s)
	}
	if s.Cores != 2 {
		t.Fatalf("Cores = %v, want 2", s.Cores)
	}
}

// TestReadMemSample_V2AndV1：v2 memory.current/memory.max（"max" = 无限
// 不发 limit）；v1 limit 极大值视为无限。
func TestReadMemSample_V2AndV1(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "memory.current"), "4096\n")
	writeFile(t, filepath.Join(dir, "memory.max"), "8192\n")
	s := readMemSample(dir)
	if s == nil || !s.HasUsed || s.Used != 4096 || !s.HasLimit || s.Limit != 8192 {
		t.Fatalf("v2 内存样本 = %+v", s)
	}

	writeFile(t, filepath.Join(dir, "memory.max"), "max\n")
	if s := readMemSample(dir); s == nil || s.HasLimit {
		t.Fatalf("memory.max=max 不应有 limit: %+v", s)
	}

	v1 := t.TempDir()
	writeFile(t, filepath.Join(v1, "memory.usage_in_bytes"), "12345\n")
	writeFile(t, filepath.Join(v1, "memory.limit_in_bytes"), "9223372036854771712\n")
	s = readMemSample(v1)
	if s == nil || !s.HasUsed || s.Used != 12345 {
		t.Fatalf("v1 用量 = %+v", s)
	}
	if s.HasLimit {
		t.Fatalf("v1 无限 limit 不应采信: %+v", s)
	}
}
