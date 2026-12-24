// Package sensorline 实现 ebpf-sensor stdout JSON Lines 的共享分类器与
// 有界行切分器。
//
// 诊断任务路径（internal/httpreport 的 sensorCapture）与常驻 daemon 插件
// 事件流路径共用本包，避免同一份 JSON Lines 契约维护两套解析：
//
//   - schema == "bpf-event/v1" → 契约事件（控制面 data_type=42）；
//   - record == "histogram"    → 直方图产物（控制面 data_type=41）；
//   - record 其他值            → 传感器本地记录（probe.status / *.stats 等，
//     只转本地日志/指标，不进控制面事件表）；
//   - 其余行                   → 非 JSON / 其他 JSON 对象（诊断路径保留原文）。
//
// 数字一律以 json.Number 解析：契约校验器（manage-plugins/bpfevent）要求数值 token
// 保真（le/count 走 uint64 语义），且证据/直方图再序列化时不丢精度。
package sensorline

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

const (
	// SchemaID 是契约事件线格式版本（与 manage-plugins/bpfevent.SchemaID 同值）。
	SchemaID = "bpf-event/v1"
	// HistogramRecord 是直方图产物记录的 record 名。
	HistogramRecord = "histogram"

	// DefaultMaxLineBytes 是常驻事件流路径的单行上限（1 MiB）：超长行整行
	// 丢弃并计数/告警，防止无换行的异常输出把进程内存打爆。契约事件与
	// 直方图批次的行体量远低于此值。
	DefaultMaxLineBytes = 1 << 20
)

// Kind 是一行 sensor stdout 的分类结果。
type Kind uint8

const (
	// KindInvalid 表示空行或非 JSON 对象行（非 JSON 文本 / 数组 / 标量）。
	KindInvalid Kind = iota
	// KindEvent 表示 bpf-event/v1 契约事件。
	KindEvent
	// KindHistogram 表示 record=histogram 的直方图产物。
	KindHistogram
	// KindLocal 表示传感器本地记录（record=<名称>，非契约）。
	KindLocal
	// KindOther 表示合法 JSON 对象但既无 schema 也无 record 标记。
	KindOther
)

// Record 是单行分类结果。
type Record struct {
	Kind   Kind
	Object map[string]any // KindInvalid 时为 nil
	Raw    string         // 去除首尾空白后的原始行
}

// ClassifyObject 按共享口径分类已解析的 JSON 对象。
// 优先级与诊断路径历史实现一致：契约事件 > 直方图产物 > 本地记录。
func ClassifyObject(obj map[string]any) Kind {
	if obj == nil {
		return KindInvalid
	}
	switch {
	case obj["schema"] == SchemaID:
		return KindEvent
	case obj["record"] == HistogramRecord:
		return KindHistogram
	case obj["record"] != nil:
		return KindLocal
	default:
		return KindOther
	}
}

// Classify 解析并分类一行 JSON Lines（自动去除首尾空白）。
// JSON 解析失败或顶层不是对象时返回 KindInvalid（Object 为 nil）。
func Classify(line string) Record {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return Record{Kind: KindInvalid, Raw: ""}
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return Record{Kind: KindInvalid, Raw: trimmed}
	}
	// 拒绝行尾多余 token（如 `{"a":1} garbage`）：整行必须是单个 JSON 值。
	if err := dec.Decode(new(struct{})); err != io.EOF {
		return Record{Kind: KindInvalid, Raw: trimmed}
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return Record{Kind: KindInvalid, Raw: trimmed}
	}
	return Record{Kind: ClassifyObject(obj), Object: obj, Raw: trimmed}
}

// RecordName 返回本地记录的 record 名称；非字符串/缺失返回空串。
func RecordName(obj map[string]any) string {
	if obj == nil {
		return ""
	}
	name, _ := obj["record"].(string)
	return name
}

// LineBuffer 是有界 JSON Lines 切分器。
//
// 按 '\n' 切行；单行超过 maxLine 字节时丢弃该行（直到下一个换行恢复）并把
// 丢弃行数累计到 Truncated 计数，缓冲占用始终不超过 maxLine 字节——
// 异常的无换行长输出不会撑爆内存。非线程安全：每个输出流独占一个实例。
type LineBuffer struct {
	maxLine   int
	pending   []byte
	dropping  bool
	truncated int64
}

// NewLineBuffer 构造有界行切分器；maxLine <= 0 取 DefaultMaxLineBytes。
func NewLineBuffer(maxLine int) *LineBuffer {
	if maxLine <= 0 {
		maxLine = DefaultMaxLineBytes
	}
	return &LineBuffer{maxLine: maxLine}
}

// MaxLine 返回单行字节上限。
func (b *LineBuffer) MaxLine() int { return b.maxLine }

// Truncated 返回因超长被丢弃的行数（累计）。
func (b *LineBuffer) Truncated() int64 { return b.truncated }

// Feed 追加一段输出并回调每个完整行（不含 '\n'，已去除尾随 '\r'）。
// 超长行不回调，只增加 Truncated 计数；未以换行结束的尾部留待下次 Feed。
func (b *LineBuffer) Feed(p []byte, emit func(line string)) {
	for len(p) > 0 {
		if b.dropping {
			idx := bytes.IndexByte(p, '\n')
			if idx < 0 {
				return
			}
			p = p[idx+1:]
			b.dropping = false
			continue
		}
		idx := bytes.IndexByte(p, '\n')
		if idx < 0 {
			if len(b.pending)+len(p) > b.maxLine {
				// 当前行已确定超限：丢弃已缓冲部分并同步计数，进入丢弃态等换行。
				b.pending = b.pending[:0]
				b.dropping = true
				b.truncated++
				return
			}
			b.pending = append(b.pending, p...)
			return
		}
		line := p[:idx]
		rest := p[idx+1:]
		if len(b.pending)+len(line) > b.maxLine {
			b.pending = b.pending[:0]
			b.truncated++
			p = rest
			continue
		}
		var out []byte
		if len(b.pending) == 0 {
			out = line
		} else {
			b.pending = append(b.pending, line...)
			out = b.pending
		}
		text := strings.TrimSuffix(string(out), "\r")
		emit(text)
		b.pending = b.pending[:0]
		p = rest
	}
}
