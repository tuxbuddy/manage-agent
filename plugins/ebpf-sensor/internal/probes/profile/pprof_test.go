package profile

import (
	"encoding/binary"
	"testing"
)

// ---- 最小 proto3 解码器（独立于编码器实现，用于结构校验） ----

type pprofField struct {
	field int
	wire  int
	val   uint64
	bytes []byte
}

// decodePprof 把 protobuf 字节流拆成字段序列（仅支持 varint / length-delimited，
// 即 pprof Profile 用到的两类 wire type；遇到其他类型立即失败）。
func decodePprof(b []byte) ([]pprofField, error) {
	var out []pprofField
	for len(b) > 0 {
		key, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, errPprof("bad tag")
		}
		b = b[n:]
		field, wire := int(key>>3), int(key&7)
		switch wire {
		case pprofWireVarint:
			v, n := binary.Uvarint(b)
			if n <= 0 {
				return nil, errPprof("bad varint")
			}
			b = b[n:]
			out = append(out, pprofField{field: field, wire: wire, val: v})
		case pprofWireBytes:
			l, n := binary.Uvarint(b)
			if n <= 0 || uint64(len(b)-n) < l {
				return nil, errPprof("bad bytes field")
			}
			b = b[n:]
			out = append(out, pprofField{field: field, wire: wire, bytes: b[:l]})
			b = b[l:]
		default:
			return nil, errPprof("unsupported wire type")
		}
	}
	return out, nil
}

type pprofErr string

func (e pprofErr) Error() string { return "pprof decode: " + string(e) }
func errPprof(s string) error    { return pprofErr(s) }

func fieldsOf(t *testing.T, b []byte, field int) [][]byte {
	t.Helper()
	all, err := decodePprof(b)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	var out [][]byte
	for _, f := range all {
		if f.field == field {
			if f.wire != pprofWireBytes {
				t.Fatalf("字段 %d 应为 length-delimited", field)
			}
			out = append(out, f.bytes)
		}
	}
	return out
}

func varintOf(t *testing.T, b []byte, field int) (uint64, bool) {
	t.Helper()
	all, err := decodePprof(b)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, f := range all {
		if f.field == field && f.wire == pprofWireVarint {
			return f.val, true
		}
	}
	return 0, false
}

// ---- 结构校验 ----

func TestEncodePprofStructure(t *testing.T) {
	folded := map[string]uint64{
		"do_idle;schedule;io_schedule": 7,
		"do_idle;hrtimer_nanosleep":    3,
	}
	raw, err := encodePprof(folded, pprofMeta{
		Freq:          99,
		TimeNanos:     1765600000000000000,
		DurationNanos: 5_000_000_000,
		Comment:       "unit-test",
	})
	if err != nil {
		t.Fatalf("encodePprof: %v", err)
	}

	// string_table：[0] 必须为 ""，且含 sample_type/period 所需字符串。
	var strs []string
	for _, payload := range fieldsOf(t, raw, pprofFieldStringTable) {
		strs = append(strs, string(payload))
	}
	if len(strs) == 0 || strs[0] != "" {
		t.Fatalf("string_table[0] 必须为空串: %q", strs)
	}
	need := map[string]bool{"samples": false, "count": false, "cpu": false, "nanoseconds": false, "unit-test": false}
	for _, s := range strs {
		if _, ok := need[s]; ok {
			need[s] = true
		}
	}
	for s, ok := range need {
		if !ok {
			t.Fatalf("string_table 缺少 %q: %q", s, strs)
		}
	}

	// sample_type 两条：["samples","count"] + ["cpu","nanoseconds"]（count 在 index 0）。
	st := fieldsOf(t, raw, pprofFieldSampleType)
	if len(st) != 2 {
		t.Fatalf("sample_type 数量 = %d, want 2", len(st))
	}
	checkVT := func(payload []byte, typ, unit string) {
		t.Helper()
		fs, err := decodePprof(payload)
		if err != nil {
			t.Fatalf("decode ValueType: %v", err)
		}
		if len(fs) != 2 {
			t.Fatalf("ValueType 字段数 = %d", len(fs))
		}
		if strs[fs[0].val] != typ || strs[fs[1].val] != unit {
			t.Fatalf("ValueType = %s/%s, want %s/%s", strs[fs[0].val], strs[fs[1].val], typ, unit)
		}
	}
	checkVT(st[0], "samples", "count")
	checkVT(st[1], "cpu", "nanoseconds")

	// sample：2 条；value = [count, count×period]；period = 1e9/99。
	samples := fieldsOf(t, raw, pprofFieldSample)
	if len(samples) != 2 {
		t.Fatalf("sample 数量 = %d, want 2", len(samples))
	}
	type sample struct {
		locs []uint64
		vals []uint64
	}
	var got []sample
	for _, payload := range samples {
		fs, err := decodePprof(payload)
		if err != nil {
			t.Fatalf("decode Sample: %v", err)
		}
		var s sample
		for _, f := range fs {
			switch {
			case f.field == 1 && f.wire == pprofWireBytes:
				s.locs = unpackVarints(t, f.bytes)
			case f.field == 2 && f.wire == pprofWireBytes:
				s.vals = unpackVarints(t, f.bytes)
			}
		}
		if len(s.vals) != 2 {
			t.Fatalf("Sample.value 长度 = %d, want 2（与 sample_type 对齐）", len(s.vals))
		}
		got = append(got, s)
	}
	period := uint64(int64(1e9) / int64(99))
	byCount := map[uint64][]uint64{}
	for _, s := range got {
		byCount[s.vals[0]] = s.locs
		if s.vals[1] != s.vals[0]*period {
			t.Fatalf("cpu 值 = %d, want count×%d", s.vals[1], period)
		}
	}
	// count=7 的样本：location 顺序 = 折叠串顺序（leaf 在前，不反转）。
	locs7 := byCount[7]
	if len(locs7) != 3 {
		t.Fatalf("count=7 栈 location 数 = %d, want 3", len(locs7))
	}
	if locs7[0] == 0 || locs7[0] == locs7[1] {
		t.Fatalf("location id 异常: %v", locs7)
	}

	// location/function 数与去重后的帧数一致（3+2 帧，do_idle 共享 → 4）。
	if n := len(fieldsOf(t, raw, pprofFieldLocation)); n != 4 {
		t.Fatalf("location 数 = %d, want 4", n)
	}
	if n := len(fieldsOf(t, raw, pprofFieldFunction)); n != 4 {
		t.Fatalf("function 数 = %d, want 4", n)
	}
	// 每条 location 恰带一个 line.function_id，且 function id 非零。
	for _, payload := range fieldsOf(t, raw, pprofFieldLocation) {
		fs, err := decodePprof(payload)
		if err != nil {
			t.Fatalf("decode Location: %v", err)
		}
		var id uint64
		var lines int
		for _, f := range fs {
			switch f.field {
			case 1:
				id = f.val
			case 4:
				lines++
				inner, err := decodePprof(f.bytes)
				if err != nil || len(inner) != 1 || inner[0].field != 1 || inner[0].val == 0 {
					t.Fatalf("Line.function_id 异常: %v %v", inner, err)
				}
			}
		}
		if id == 0 || lines != 1 {
			t.Fatalf("Location id/line 异常: id=%d lines=%d", id, lines)
		}
	}

	// time / duration / period。
	if v, ok := varintOf(t, raw, pprofFieldTimeNanos); !ok || v != uint64(1765600000000000000) {
		t.Fatalf("time_nanos = %d ok=%v", v, ok)
	}
	if v, ok := varintOf(t, raw, pprofFieldDurationNanos); !ok || v != 5_000_000_000 {
		t.Fatalf("duration_nanos = %d ok=%v", v, ok)
	}
	if v, ok := varintOf(t, raw, pprofFieldPeriod); !ok || v != period {
		t.Fatalf("period = %d, want %d", v, period)
	}
}

func unpackVarints(t *testing.T, b []byte) []uint64 {
	t.Helper()
	var out []uint64
	for len(b) > 0 {
		v, n := binary.Uvarint(b)
		if n <= 0 {
			t.Fatalf("packed varint 损坏")
		}
		out = append(out, v)
		b = b[n:]
	}
	return out
}

// ---- 空聚合 / 非法频率 ----

func TestEncodePprofEdge(t *testing.T) {
	raw, err := encodePprof(nil, pprofMeta{Freq: 19})
	if err != nil {
		t.Fatalf("空聚合应可编码: %v", err)
	}
	if n := len(fieldsOf(t, raw, pprofFieldSample)); n != 0 {
		t.Fatalf("空聚合 sample 数 = %d", n)
	}
	if n := len(fieldsOf(t, raw, pprofFieldStringTable)); n < 5 {
		t.Fatalf("string_table 仍应含固定串: %d", n)
	}
	// 频率归一：<=0 取默认 99，不报错。
	if _, err := encodePprof(map[string]uint64{"a;b": 1}, pprofMeta{Freq: 0}); err != nil {
		t.Fatalf("Freq=0 应回退默认: %v", err)
	}
}

// ---- 相邻叶帧去重（perf 记两次叶帧） ----

func TestEncodePprofDedupLeaf(t *testing.T) {
	raw, err := encodePprof(map[string]uint64{"io_schedule;io_schedule;schedule": 1},
		pprofMeta{Freq: 99})
	if err != nil {
		t.Fatal(err)
	}
	samples := fieldsOf(t, raw, pprofFieldSample)
	if len(samples) != 1 {
		t.Fatalf("sample 数 = %d", len(samples))
	}
	fs, err := decodePprof(samples[0])
	if err != nil {
		t.Fatal(err)
	}
	var locs []uint64
	for _, f := range fs {
		if f.field == 1 {
			locs = unpackVarints(t, f.bytes)
		}
	}
	if len(locs) != 2 {
		t.Fatalf("相邻同名帧应合并为 2 个 location: %v", locs)
	}
}

// ---- golden 字节（防编码漂移） ----
//
// 生成方式：TestEncodePprofGolden 中打印 hex；结构已由上面的独立解码器校验，
// 此处只锁字节稳定性（proto 字段号/顺序变更会立刻暴露）。
const goldenFoldedCount = 3

func TestEncodePprofGolden(t *testing.T) {
	folded := map[string]uint64{"leaf_fn;root_fn": goldenFoldedCount}
	raw, err := encodePprof(folded, pprofMeta{Freq: 99, TimeNanos: 1000, DurationNanos: 2000})
	if err != nil {
		t.Fatal(err)
	}
	// golden：整段字节锁定（字段号/顺序/编码变更立即暴露）。
	// 结构正确性由 TestEncodePprofStructure 的独立解码器校验；此串为
	// 首次运行输出，已逐字段手工核对（sample_type/samples,count →
	// cpu,nanoseconds；location_id leaf 在前；string_table[0]=""；
	// time=1000 duration=2000 period=1e9/99）。
	const golden = "0a04080110020a0408031004120b0a020102120503b6c6b90e2206080122020801" +
		"22060802220208022a04080110052a04080210063200320773616d706c65733205636f" +
		"756e743203637075320b6e616e6f7365636f6e647332076c6561665f666e3207726f6f" +
		"745f666e48e80750d00f5a04080310046092c2e804"
	hexStr := hexEncode(raw)
	if hexStr != golden {
		t.Fatalf("golden 字节漂移:\n got %s\nwant %s", hexStr, golden)
	}
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out)
}
