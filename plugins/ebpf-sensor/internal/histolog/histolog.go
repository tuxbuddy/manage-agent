// Package histolog 实现 BPF 探针共享的 log2 直方图编解码。
//
// 桶定义与内核侧 sensor_log2_slot（bpf/sensor_bpf.h）严格一致：
//
//	slot 0   覆盖 (0, 1]，桶上界 le = 2^0 = 1
//	slot i>0 覆盖 (2^(i-1), 2^i]，桶上界 le = 2^i
//	超过 MaxSlots-1 的取值全部钳制进最后一桶
//
// 内核侧以 per-CPU 数组累加 slot 计数，用户态周期读取并聚合为
// 「累计计数 + 桶上界」形式，直接满足 internal/bpfevent 的直方图契约
// （le 严格升序、count 不回退）。本包不依赖内核，可在任意平台测试。
package histolog

import (
	"encoding/binary"
	"runtime"
)

// MaxSlots 是 log2 直方图桶数（与 C 侧 SENSOR_MAX_SLOTS 一致）。
// 32 个桶覆盖到 2^31 个单位（纳秒 ≈ 2.1s，微秒 ≈ 35.8min），更大取值钳制进最后一桶。
const MaxSlots = 32

// hostByteOrder 返回宿主字节序，用于解码内核 per-CPU map 的原始字节。
func hostByteOrder() binary.ByteOrder {
	switch runtime.GOARCH {
	case "amd64", "arm64", "arm", "386", "loong64", "mips64le", "mipsle", "ppc64le", "riscv64":
		return binary.LittleEndian
	default:
		return binary.BigEndian
	}
}

// Log2Slot 是 sensor_log2_slot 的用户态镜像（单测基准）。
func Log2Slot(v uint64) uint32 {
	if v == 0 {
		return 0
	}
	// 与 C 侧一致：先钳制到 u32 上限再取 log2。
	if v > 0xFFFFFFFF {
		v = 0xFFFFFFFF
	}
	l := uint64(0)
	for i := uint(0); i < 32; i++ {
		if v&(1<<i) != 0 {
			l = uint64(i)
		}
	}
	slot := uint32(l) + 1
	if slot >= MaxSlots {
		return MaxSlots - 1
	}
	return slot
}

// BucketLE 返回 slot 对应的桶上界 le（与内部值同单位）。
func BucketLE(slot uint32) uint64 {
	return uint64(1) << slot
}

// DecodePerCPUHistogram 把 per-CPU 数组 map 的原始值（每 CPU MaxSlots×8 字节的
// 连续 u64 计数）解码为全 CPU 累加的 slot 计数。
//
// raw 长度必须正好是 cpus*MaxSlots*8 字节，否则返回错误（避免静默错位）。
func DecodePerCPUHistogram(raw []byte, cpus int) ([]uint64, error) {
	const width = MaxSlots * 8
	if len(raw) != cpus*width {
		return nil, &SizeMismatchError{Want: cpus * width, Got: len(raw)}
	}
	out := make([]uint64, MaxSlots)
	bo := hostByteOrder()
	for c := 0; c < cpus; c++ {
		base := c * width
		for i := 0; i < MaxSlots; i++ {
			out[i] += bo.Uint64(raw[base+i*8 : base+i*8+8])
		}
	}
	return out, nil
}

// SizeMismatchError 表示 per-CPU 原始值长度与 CPU 数不符。
type SizeMismatchError struct {
	Want, Got int
}

func (e *SizeMismatchError) Error() string {
	return "per-CPU 值长度不匹配：期望 " + itoa(e.Want) + " 字节，实际 " + itoa(e.Got) + " 字节"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// HistogramMap 把 slot 计数转换为 internal/bpfevent 契约的直方图对象
// （{"buckets":[{"le":…,"count":…},…]}，count 为累计值）。
//
// 只有累计计数 > 0 的桶才输出；全零样本返回的 buckets 为空，
// 调用方应跳过该窗口的事件发射（契约禁止空 buckets）。
func HistogramMap(slotCounts []uint64) map[string]any {
	var cum uint64
	var buckets []any
	for slot, n := range slotCounts {
		if n == 0 {
			continue
		}
		cum += n
		le := float64(BucketLE(uint32(slot)))
		buckets = append(buckets, map[string]any{
			// le/count 以数值写入；bpfevent 校验器经 json.Number 解析，
			// 超过 2^53 的计数同样安全（发射前会整体过 ValidateHistogramMap）。
			"le":    le,
			"count": cum,
		})
	}
	if buckets == nil {
		return map[string]any{"buckets": []any{}}
	}
	return map[string]any{"buckets": buckets}
}

// Total 返回 slot 计数的总样本数。
func Total(slotCounts []uint64) uint64 {
	var t uint64
	for _, n := range slotCounts {
		t += n
	}
	return t
}
