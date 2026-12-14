package cpu

import (
	"testing"
)

// TestUsageMetrics_UnderflowGuard 验证当计数器回绕/重置（current < last）时，
// safeDiff 不会因 uint64 下溢产生巨大错误值或 panic，而是返回无效差值错误。
// 用纯函数 UsageMetrics 夹具化（不再依赖本机 /proc/stat，darwin 也能跑）。
func TestUsageMetrics_UnderflowGuard(t *testing.T) {
	// prev 接近 uint64 上限，current 为正常小值 → 触发 current < last 回绕分支。
	prev := &CpuStats{
		User: ^uint64(0) - 1, Nice: ^uint64(0) - 1, System: ^uint64(0) - 1,
		Idle: ^uint64(0) - 1, IOWait: ^uint64(0) - 1, IRQ: ^uint64(0) - 1,
		SoftIRQ: ^uint64(0) - 1, Steal: ^uint64(0) - 1, Guest: ^uint64(0) - 1, GuestNice: ^uint64(0) - 1,
	}
	cur := &CpuStats{User: 100, Idle: 100}

	// 所有 safeDiff 应为 0，totalDiff==0，返回 invalid cpu time difference。
	metrics, err := UsageMetrics(prev, cur, 1)
	if err == nil {
		t.Fatalf("expected error for counter wraparound, got metrics: %v", metrics)
	}
}

// TestUsageMetrics_TotalUsageClamped 验证总体 CPU 使用率始终被约束在 [0, 100]。
func TestUsageMetrics_TotalUsageClamped(t *testing.T) {
	prev := &CpuStats{}
	cur := &CpuStats{User: 50, System: 30, Idle: 100, IOWait: 20}

	metrics, err := UsageMetrics(prev, cur, 1)
	if err != nil {
		t.Fatalf("UsageMetrics returned error: %v", err)
	}
	seen := map[string]bool{}
	for _, m := range metrics {
		seen[m.Name] = true
		if m.NumValue == nil {
			t.Fatalf("%s NumValue is nil", m.Name)
		}
		if *m.NumValue < 0 || *m.NumValue > 100 {
			t.Errorf("%s = %v, want within [0, 100]", m.Name, *m.NumValue)
		}
	}
	// 11 个 CPU 使用率指标一个不能少（字典对账的输入）
	want := []string{
		"cpu_usage", "user_usage", "nice_usage", "system_usage", "idle_usage",
		"iowait_usage", "irq_usage", "softirq_usage", "steal_usage",
		"guest_usage", "guest_nice_usage",
	}
	for _, name := range want {
		if !seen[name] {
			t.Errorf("missing metric %s", name)
		}
	}
}

// TestParseCpuStats_Fixture 验证 /proc/stat aggregate 行解析。
func TestParseCpuStats_Fixture(t *testing.T) {
	content := "cpu  100 10 200 8000 100 5 15 0 0 0\n" +
		"cpu0 50 5 100 4000 50 2 7 0 0 0\n"
	st, err := ParseCpuStats(content)
	if err != nil {
		t.Fatalf("ParseCpuStats: %v", err)
	}
	if st.User != 100 || st.Nice != 10 || st.System != 200 || st.Idle != 8000 ||
		st.IOWait != 100 || st.IRQ != 5 || st.SoftIRQ != 15 {
		t.Errorf("unexpected stats: %+v", st)
	}
	if _, err := ParseCpuStats("no cpu line\n"); err == nil {
		t.Errorf("expected error when aggregate cpu line missing")
	}
}
