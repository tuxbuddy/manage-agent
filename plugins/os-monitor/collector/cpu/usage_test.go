package cpu

import (
	"testing"
	"time"
)

// TestUsageTask_UnderflowGuard 验证当计数器回绕/重置（current < last）时，
// safeDiff 不会因 uint64 下溢产生巨大错误值或 panic，而是返回无效差值错误。
func TestUsageTask_UnderflowGuard(t *testing.T) {
	u := &UsageTask{
		// lastStats 设置为接近 uint64 上限的极大值，真实 /proc/stat 的当前值必然小于它，
		// 从而触发 current < last 的回绕分支。
		lastStats: &CpuStats{
			User: ^uint64(0) - 1, Nice: ^uint64(0) - 1, System: ^uint64(0) - 1,
			Idle: ^uint64(0) - 1, IOWait: ^uint64(0) - 1, IRQ: ^uint64(0) - 1,
			SoftIRQ: ^uint64(0) - 1, Steal: ^uint64(0) - 1, Guest: ^uint64(0) - 1, GuestNice: ^uint64(0) - 1,
		},
	}
	u.LastRunTime = time.Now().Add(-time.Second)

	// 不应 panic；所有 safeDiff 应为 0，totalDiff==0，返回 invalid cpu time difference。
	metrics, err := u.DoCollect(time.Now())
	if err == nil {
		t.Fatalf("expected error for counter wraparound, got metrics: %v", metrics)
	}
}

// TestUsageTask_TotalUsageClamped 验证总体 CPU 使用率始终被约束在 [0, 100]。
func TestUsageTask_TotalUsageClamped(t *testing.T) {
	u := &UsageTask{
		// lastStats 全 0（非 nil），safeDiff(current, 0) = current，进入正常计算路径。
		lastStats: &CpuStats{},
	}
	u.LastRunTime = time.Now().Add(-time.Second)

	metrics, err := u.DoCollect(time.Now())
	if err != nil {
		t.Fatalf("DoCollect returned error: %v", err)
	}
	for _, m := range metrics {
		if m.Name != "cpu_usage" {
			continue
		}
		if m.NumValue == nil {
			t.Fatalf("cpu_usage NumValue is nil")
		}
		v := *m.NumValue
		if v < 0 || v > 100 {
			t.Errorf("cpu_usage = %v, want within [0, 100]", v)
		}
	}
}
