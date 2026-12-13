package histolog

import (
	"encoding/binary"
	"reflect"
	"testing"
)

// TestDecodePerCPUHistogram 校验 per-CPU 原始值解码（按 host 字节序逐 CPU 累加）。
func TestDecodePerCPUHistogram(t *testing.T) {
	cpus := 2
	bo := binary.LittleEndian // 用 LE 构造：解码在 darwin/arm64 与 linux/amd64 上同为 LE
	raw := make([]byte, cpus*MaxSlots*8)
	for c := 0; c < cpus; c++ {
		base := c * MaxSlots * 8
		bo.PutUint64(raw[base+4*8:], uint64(10+c*2)) // slot 4
		bo.PutUint64(raw[base+31*8:], 1)             // 最后一桶
	}
	got, err := DecodePerCPUHistogram(raw, cpus)
	if err != nil {
		t.Fatalf("DecodePerCPUHistogram: %v", err)
	}
	// slot4：CPU0 计 10、CPU1 计 12，共 22；最后一桶每 CPU 各 1。
	if got[4] != 22 || got[31] != 2 {
		t.Fatalf("解码错误: %v", got)
	}

	if _, err := DecodePerCPUHistogram(raw[:len(raw)-8], cpus); err == nil {
		t.Fatal("长度不匹配应报错")
	}
}

// TestHistogramMapCumulative 校验桶累计计数与零桶跳过。
func TestHistogramMapCumulative(t *testing.T) {
	counts := make([]uint64, MaxSlots)
	counts[0] = 1
	counts[2] = 3 // 累计 4
	counts[5] = 2 // 累计 6
	m := HistogramMap(counts)
	buckets, ok := m["buckets"].([]any)
	if !ok {
		t.Fatalf("buckets 缺失: %v", m)
	}
	if len(buckets) != 3 {
		t.Fatalf("应为 3 个非零桶，got %d", len(buckets))
	}
	wantLE := []uint64{1, 4, 32}
	wantCount := []uint64{1, 4, 6}
	for i, b := range buckets {
		bm, ok := b.(map[string]any)
		if !ok {
			t.Fatalf("桶 %d 不是对象: %v", i, b)
		}
		if got := bm["le"].(float64); got != float64(wantLE[i]) {
			t.Fatalf("桶 %d le=%v want %d", i, got, wantLE[i])
		}
		if got := bm["count"].(uint64); got != wantCount[i] {
			t.Fatalf("桶 %d count=%v want %d", i, got, wantCount[i])
		}
	}
}

// TestHistogramMapEmpty 校验全零直方图返回空桶数组（调用方应跳过发射）。
func TestHistogramMapEmpty(t *testing.T) {
	m := HistogramMap(make([]uint64, MaxSlots))
	buckets, ok := m["buckets"].([]any)
	if !ok || len(buckets) != 0 {
		t.Fatalf("空直方图应为空桶数组: %v", m)
	}
}

// TestLog2SlotClamp 校验钳制语义。
func TestLog2SlotClamp(t *testing.T) {
	if got := Log2Slot(1 << 40); got != MaxSlots-1 {
		t.Fatalf("超大值应钳制进最后一桶，got %d", got)
	}
	if got := Log2Slot(0); got != 0 {
		t.Fatalf("0 应落在 slot 0，got %d", got)
	}
}

// TestHostByteOrderCoversGOARCH 保证映射覆盖本平台（防止新增 GOARCH 漏配）。
func TestHostByteOrderCoversGOARCH(t *testing.T) {
	bo := hostByteOrder()
	var b [8]byte
	bo.PutUint64(b[:], 0x0102030405060708)
	// 只验证能取回；字节序正确性由 DecodePerCPUHistogram 的跨平台数值测试间接保证。
	if reflect.DeepEqual(b, [8]byte{}) {
		t.Fatal("hostByteOrder 未写入数据")
	}
}
