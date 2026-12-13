package profile

// pprof Profile protobuf 手写编码（manage-agent#16 pprof 制品）。
//
// 为什么手写：pprof 的 Profile 消息只有一小簇字段（sample_type / sample /
// location / function / string_table / time / duration / period / comment），
// 按 proto3 wire format 直接拼装百来行、零新增依赖（sensor 模块 go.mod 不引
// google.golang.org/protobuf 生成代码，也不引入 github.com/google/pprof——
// 后者会拖进一整棵依赖树）。字段号严格对齐 perftools.profiles 的
// proto/profile.proto，golden 字节测试防漂移。
//
// 顺序约定（诚实边界）：本探针的折叠链与 perf callchain 同序——ips[0] 为
// 被打断的叶帧（PERF_SAMPLE_IP），随后是调用者方向的帧；pprof 规范要求
// Sample.location_id[0] 为 leaf，因此按折叠串顺序直接映射，不反转。帧按
// 名称去重为 Location/Function（符号化已在折叠阶段完成：内核帧来自
// kallsyms，用户帧为 ELF 符号或十六进制回退，绝不伪造符号）。
import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

// pprof Profile 消息字段号（proto/profile.proto，package perftools.profiles）。
const (
	pprofFieldSampleType    = 1
	pprofFieldSample        = 2
	pprofFieldLocation      = 4
	pprofFieldFunction      = 5
	pprofFieldStringTable   = 6
	pprofFieldTimeNanos     = 9
	pprofFieldDurationNanos = 10
	pprofFieldPeriodType    = 11
	pprofFieldPeriod        = 12
	pprofFieldComment       = 13
)

// proto3 wire types。
const (
	pprofWireVarint = 0
	pprofWireBytes  = 2
)

// pprofMeta 是与栈内容无关的元数据。
type pprofMeta struct {
	// Freq 是采样频率 Hz（period = 1e9/Freq 纳秒，value[1] = count×period）。
	Freq int
	// TimeNanos / DurationNanos 对应 time_nanos / duration_nanos（wall clock）。
	TimeNanos     int64
	DurationNanos int64
	// SampleCap 限制入样栈数（0 = 不限）；超出按 count 降序截断，由调用方计数。
	SampleCap int
	// Comment 是自由文本注释（写入 string_table，仅供人读）。
	Comment string
}

// pprofWriter 是最小 proto3 编码器（varint + length-delimited 即可覆盖本子集）。
type pprofWriter struct{ b []byte }

func (w *pprofWriter) varint(v uint64) {
	w.b = binary.AppendUvarint(w.b, v)
}

// tag 写入字段头（field_number << 3 | wire_type）。
func (w *pprofWriter) tag(field, wire int) {
	w.varint(uint64(field)<<3 | uint64(wire))
}

// varintField 写入标量 varint 字段（int64 非负值即原值的补码位模式）。
func (w *pprofWriter) varintField(field int, v uint64) {
	w.tag(field, pprofWireVarint)
	w.varint(v)
}

// bytesField 写入 length-delimited 字段。
func (w *pprofWriter) bytesField(field int, payload []byte) {
	w.tag(field, pprofWireBytes)
	w.varint(uint64(len(payload)))
	w.b = append(w.b, payload...)
}

// packedVarints 把多个 varint 打包为一段字节（proto3 repeated 数值默认 packed）。
func packedVarints(vals []uint64) []byte {
	var out []byte
	for _, v := range vals {
		out = binary.AppendUvarint(out, v)
	}
	return out
}

// pprofProfile 是 encodePprof 的中间表示（先建全量索引，再一次性序列化）。
type pprofProfile struct {
	strs      []string
	strIdx    map[string]int64
	locIDs    []uint64 // Location.id 序列（创建顺序）
	locFrame  []string // locIDs[i] 对应的折叠帧名
	fnIDs     []uint64 // Function.id（与 loc 同序同数）
	samples   [][]uint64
	sampleCnt []uint64
	periodNS  int64
}

func newPprofProfile(meta pprofMeta) *pprofProfile {
	p := &pprofProfile{
		strs:   []string{""},
		strIdx: map[string]int64{},
	}
	p.strIdx[""] = 0
	return p
}

func (p *pprofProfile) addStr(s string) int64 {
	if i, ok := p.strIdx[s]; ok {
		return i
	}
	p.strs = append(p.strs, s)
	i := int64(len(p.strs) - 1)
	p.strIdx[s] = i
	return i
}

// ensureFrame 把折叠帧名映射为 Location/Function（按名去重）。
func (p *pprofProfile) ensureFrame(frame string) uint64 {
	for i, f := range p.locFrame {
		if f == frame {
			return p.locIDs[i]
		}
	}
	id := uint64(len(p.locIDs) + 1)
	p.locIDs = append(p.locIDs, id)
	p.locFrame = append(p.locFrame, frame)
	p.fnIDs = append(p.fnIDs, id)
	return id
}

// encodePprof 把折叠栈聚合编码为未压缩的 pprof Profile protobuf。
//
// 折叠链约定：key 形如 "frame;frame;frame"（与 profile.artifact 的 folded
// 字段一致，叶帧在前），value 为该栈的采样数。sample_type 按惯例
// ["samples","count"]（count 在 index 0）+ ["cpu","nanoseconds"]；
// 每样本 value = [count, count×1e9/Freq]（频率采样的 CPU 时间近似）。
func encodePprof(folded map[string]uint64, meta pprofMeta) ([]byte, error) {
	if meta.Freq <= 0 {
		meta.Freq = MaxFreq
	}
	periodNS := int64(1e9) / int64(meta.Freq)
	if periodNS <= 0 {
		return nil, fmt.Errorf("pprof: invalid freq %d", meta.Freq)
	}

	p := newPprofProfile(meta)
	p.periodNS = periodNS
	// 固定字符串先行注册（sample_type / period_type / comment）。
	idxSamples := p.addStr("samples")
	idxCount := p.addStr("count")
	idxCPU := p.addStr("cpu")
	idxNS := p.addStr("nanoseconds")
	idxComment := int64(-1)
	if meta.Comment != "" {
		idxComment = p.addStr(meta.Comment)
	}

	// 入样栈：count 降序，按 SampleCap 截断（与 folded 制品同口径）。
	type entry struct {
		chain string
		count uint64
	}
	entries := make([]entry, 0, len(folded))
	for chain, c := range folded {
		if chain == "" || c == 0 {
			continue
		}
		entries = append(entries, entry{chain: chain, count: c})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].count != entries[j].count {
			return entries[i].count > entries[j].count
		}
		return entries[i].chain < entries[j].chain
	})
	if meta.SampleCap > 0 && len(entries) > meta.SampleCap {
		entries = entries[:meta.SampleCap]
	}

	for _, e := range entries {
		frames := strings.Split(e.chain, ";")
		ids := make([]uint64, 0, len(frames))
		last := ""
		for _, f := range frames {
			if f == "" || f == "(no stack)" {
				continue
			}
			// perf 会把叶帧记两次（PERF_SAMPLE_IP + callchain[0]）：相邻同名
			// 帧合并，避免渲染出虚假的自递归。
			if f == last && len(ids) > 0 {
				continue
			}
			ids = append(ids, p.ensureFrame(f))
			last = f
		}
		if len(ids) == 0 {
			continue
		}
		p.samples = append(p.samples, ids)
		p.sampleCnt = append(p.sampleCnt, e.count)
	}

	return p.marshal(meta, idxSamples, idxCount, idxCPU, idxNS, idxComment), nil
}

// marshal 一次性序列化全部消息（字段按号升序，便于 golden 比对）。
func (p *pprofProfile) marshal(meta pprofMeta, idxSamples, idxCount, idxCPU, idxNS, idxComment int64) []byte {
	var w pprofWriter

	// 1: repeated ValueType sample_type（count 在 index 0 是 pprof 惯例）。
	writeVT := func(dst *pprofWriter, field int, typ, unit int64) {
		var m pprofWriter
		m.varintField(1, uint64(typ))
		m.varintField(2, uint64(unit))
		dst.bytesField(field, m.b)
	}
	writeVT(&w, pprofFieldSampleType, idxSamples, idxCount)
	writeVT(&w, pprofFieldSampleType, idxCPU, idxNS)

	// 2: repeated Sample（location_id[0] = leaf）。
	for i, ids := range p.samples {
		var s pprofWriter
		s.bytesField(1, packedVarints(ids))
		s.bytesField(2, packedVarints([]uint64{p.sampleCnt[i], uint64(int64(p.sampleCnt[i]) * p.periodNS)}))
		w.bytesField(pprofFieldSample, s.b)
	}

	// 4: repeated Location（无 mapping/address：符号化已在折叠阶段完成）。
	for i, id := range p.locIDs {
		var m pprofWriter
		m.varintField(1, id)
		var line pprofWriter
		line.varintField(1, p.fnIDs[i])
		m.bytesField(4, line.b)
		w.bytesField(pprofFieldLocation, m.b)
	}

	// 5: repeated Function（name 指向 string_table）。
	for i, id := range p.fnIDs {
		var m pprofWriter
		m.varintField(1, id)
		m.varintField(2, uint64(p.addStr(p.locFrame[i])))
		w.bytesField(pprofFieldFunction, m.b)
	}

	// 6: repeated string_table（[0] 必须为 ""）。
	for _, s := range p.strs {
		w.bytesField(pprofFieldStringTable, []byte(s))
	}

	// 9/10: 采集起始时间与实际时长（wall clock 元信息）。
	if meta.TimeNanos > 0 {
		w.varintField(pprofFieldTimeNanos, uint64(meta.TimeNanos))
	}
	if meta.DurationNanos > 0 {
		w.varintField(pprofFieldDurationNanos, uint64(meta.DurationNanos))
	}

	// 11/12: period_type = cpu/nanoseconds，period = 1e9/Freq。
	writeVT(&w, pprofFieldPeriodType, idxCPU, idxNS)
	w.varintField(pprofFieldPeriod, uint64(p.periodNS))

	// 13: comment（人读元信息，如符号化标注）。
	if idxComment >= 0 {
		w.varintField(pprofFieldComment, uint64(idxComment))
	}
	return w.b
}
