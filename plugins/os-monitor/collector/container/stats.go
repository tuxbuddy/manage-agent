package container

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// cpuSample 是单容器 cgroup 的 CPU 样本（v1/v2 文件并存时按存在者取，
// 缺文件 = 对应字段缺席，绝不伪造 0 读数）。
type cpuSample struct {
	UsageUSec     uint64 // 累计 CPU 时间（微秒）：v2 usage_usec / v1 cpuacct.usage(ns→us)
	Periods       uint64 // 窗口节流分母（nr_periods）
	Throttled     uint64 // nr_throttled
	ThrottledUSec uint64 // throttled_usec

	HasUsage    bool // 有累计 CPU 时间（cpu_usage 指标可用）
	HasThrottle bool // 三键齐备（cpu_throttled 指标可用）
	// Cores 是配额归一化核数：cpu.max / cfs_quota÷period；0 = 无配额
	//（用法按整机核数归一）。
	Cores float64
}

// memSample 是单容器 cgroup 的内存样本。
type memSample struct {
	Used     uint64 // 当前用量（字节）
	Limit    uint64 // 上限（字节）；0 = 无限/未知（不发 limit 行）
	HasUsed  bool
	HasLimit bool
}

// cpuStatParse 解析 cpu.stat 文本：逐键记录存在性（异常行忽略，与
// system-monitor / collector/cgroup 同口径）。usage_usec 为 v2 独有，
// v1 的三键只有节流计数。
func cpuStatParse(text string) (s cpuSample, ok bool) {
	var seenUsage, seenPeriods, seenThrottled, seenThrottledUS bool
	for _, line := range strings.Split(text, "\n") {
		it := strings.Fields(line)
		if len(it) != 2 {
			continue
		}
		v, err := strconv.ParseUint(it[1], 10, 64)
		if err != nil {
			continue
		}
		switch it[0] {
		case "usage_usec":
			s.UsageUSec, seenUsage = v, true
		case "nr_periods":
			s.Periods, seenPeriods = v, true
		case "nr_throttled":
			s.Throttled, seenThrottled = v, true
		case "throttled_usec":
			s.ThrottledUSec, seenThrottledUS = v, true
		}
	}
	s.HasUsage = seenUsage
	s.HasThrottle = seenPeriods && seenThrottled && seenThrottledUS
	ok = seenUsage || s.HasThrottle
	return s, ok
}

// readCPUSample 读目录下的 CPU 样本（尽力而为：v2 cpu.stat/cpu.max 与
// v1 cpuacct.usage/cpu.stat/cpu.cfs_* 按存在者读取）。全部缺失 → nil。
func readCPUSample(dir string) *cpuSample {
	var out *cpuSample
	ensure := func() *cpuSample {
		if out == nil {
			out = &cpuSample{}
		}
		return out
	}

	if raw, err := os.ReadFile(filepath.Join(dir, "cpu.stat")); err == nil {
		if s, ok := cpuStatParse(string(raw)); ok {
			e := ensure()
			e.Periods, e.Throttled, e.ThrottledUSec = s.Periods, s.Throttled, s.ThrottledUSec
			e.HasThrottle = s.HasThrottle
			if s.HasUsage {
				e.UsageUSec, e.HasUsage = s.UsageUSec, true
			}
		}
	}
	// v1 累计时间：cpuacct.usage 纳秒 → 微秒。
	if raw, err := os.ReadFile(filepath.Join(dir, "cpuacct.usage")); err == nil {
		if ns, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64); err == nil {
			e := ensure()
			e.UsageUSec, e.HasUsage = ns/1000, true
		}
	}
	// 配额：v2 cpu.max（"max <period>" 或 "<quota> <period>"）。
	if raw, err := os.ReadFile(filepath.Join(dir, "cpu.max")); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) == 2 && fields[0] != "max" {
			if quota, err1 := strconv.ParseFloat(fields[0], 64); err1 == nil {
				if period, err2 := strconv.ParseFloat(fields[1], 64); err2 == nil && period > 0 {
					ensure().Cores = quota / period
				}
			}
		}
	} else {
		// v1 cpu.cfs_quota_us / cpu.cfs_period_us（-1 = 无配额）。
		var quota, period float64
		if raw, err := os.ReadFile(filepath.Join(dir, "cpu.cfs_quota_us")); err == nil {
			if q, err := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64); err == nil && q > 0 {
				quota = q
			}
		}
		if raw, err := os.ReadFile(filepath.Join(dir, "cpu.cfs_period_us")); err == nil {
			if p, err := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64); err == nil && p > 0 {
				period = p
			}
		}
		if quota > 0 && period > 0 {
			ensure().Cores = quota / period
		}
	}
	return out
}

// unlimitedMemThreshold：v1 memory.limit_in_bytes 无限时内核给极大值
// （约 2^63-4096），≥ 1<<62 视为无限。
const unlimitedMemThreshold = uint64(1) << 62

// readMemSample 读目录下的内存样本（v2 memory.current/memory.max 与
// v1 memory.usage_in_bytes/memory.limit_in_bytes 按存在者读取）。
func readMemSample(dir string) *memSample {
	var out *memSample
	ensure := func() *memSample {
		if out == nil {
			out = &memSample{}
		}
		return out
	}

	if raw, err := os.ReadFile(filepath.Join(dir, "memory.current")); err == nil {
		if v, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64); err == nil {
			e := ensure()
			e.Used, e.HasUsed = v, true
		}
	} else if raw, err := os.ReadFile(filepath.Join(dir, "memory.usage_in_bytes")); err == nil {
		if v, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64); err == nil {
			e := ensure()
			e.Used, e.HasUsed = v, true
		}
	}

	if raw, err := os.ReadFile(filepath.Join(dir, "memory.max")); err == nil {
		text := strings.TrimSpace(string(raw))
		if text != "max" {
			if v, err := strconv.ParseUint(text, 10, 64); err == nil && v < unlimitedMemThreshold {
				e := ensure()
				e.Limit, e.HasLimit = v, true
			}
		}
	} else if raw, err := os.ReadFile(filepath.Join(dir, "memory.limit_in_bytes")); err == nil {
		if v, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64); err == nil &&
			v < unlimitedMemThreshold {
			e := ensure()
			e.Limit, e.HasLimit = v, true
		}
	}
	return out
}
