package net

import (
	"os"
	"testing"
)

const (
	sockstatMemFixture = `TCP: inuse 34 orphan 2 tw 12 alloc 40 mem 58
UDP: inuse 8 mem 0
`
	// 三个页阈值：low high max——限额取第三个（max 高水位）
	tcpMemFixture = "187110 249480 374220\n"
)

func TestParseTcpSockstatMem(t *testing.T) {
	v, err := ParseTcpSockstatMem(sockstatMemFixture)
	if err != nil {
		t.Fatalf("ParseTcpSockstatMem: %v", err)
	}
	if v != 58 {
		t.Errorf("mem = %v, want 58", v)
	}
	if _, err := ParseTcpSockstatMem("UDP: inuse 8 mem 0\n"); err == nil {
		t.Errorf("missing TCP line should error")
	}
}

func TestParseTcpMemLimit(t *testing.T) {
	v, err := ParseTcpMemLimit(tcpMemFixture)
	if err != nil {
		t.Fatalf("ParseTcpMemLimit: %v", err)
	}
	if v != 374220 {
		t.Errorf("limit = %v, want 374220 (third threshold)", v)
	}
	if _, err := ParseTcpMemLimit("1 2\n"); err == nil {
		t.Errorf("too-few thresholds should error")
	}
}

func TestBuildTcpMemoryMetrics(t *testing.T) {
	metrics := BuildTcpMemoryMetrics(58, 374220, 7)
	if len(metrics) != 4 {
		t.Fatalf("len = %d, want 4", len(metrics))
	}
	byName := map[string]float64{}
	for _, m := range metrics {
		if m.TsNs != 7 {
			t.Errorf("%s TsNs = %d, want 7", m.Name, m.TsNs)
		}
		byName[m.Name] = *m.NumValue
	}
	if byName["kernel_monitor.tcp_memory.usage_pages"] != 58 {
		t.Errorf("usage_pages = %v", byName["kernel_monitor.tcp_memory.usage_pages"])
	}
	if byName["kernel_monitor.tcp_memory.limit_pages"] != 374220 {
		t.Errorf("limit_pages = %v", byName["kernel_monitor.tcp_memory.limit_pages"])
	}
	// usage_percent = 58/374220*100 ≈ 0.0155
	wantPercent := 58.0 / 374220.0 * 100.0
	if diff := byName["kernel_monitor.tcp_memory.usage_percent"] - wantPercent; diff > 1e-9 || diff < -1e-9 {
		t.Errorf("usage_percent = %v, want %v", byName["kernel_monitor.tcp_memory.usage_percent"], wantPercent)
	}
	// usage_bytes = pages × 本机页大小（如实换算）
	if byName["kernel_monitor.tcp_memory.usage_bytes"] != 58*float64(int(os.Getpagesize())) {
		t.Errorf("usage_bytes = %v", byName["kernel_monitor.tcp_memory.usage_bytes"])
	}
}

// TestBuildTcpMemoryMetrics_ZeroLimit 限额为 0（内核异常）时百分比记 0，不除零。
func TestBuildTcpMemoryMetrics_ZeroLimit(t *testing.T) {
	metrics := BuildTcpMemoryMetrics(58, 0, 1)
	for _, m := range metrics {
		if m.Name == "kernel_monitor.tcp_memory.usage_percent" && *m.NumValue != 0 {
			t.Errorf("usage_percent with zero limit = %v, want 0", *m.NumValue)
		}
	}
}
