// Package emit 实现 ebpf-sensor 的 JSON Lines 事件发射器。
//
// 输出三类记录（每行一个 JSON 对象，向下游按字段区分）：
//
//  1. bpf-event/v1 契约事件（跨仓消费，遵循 golden-vector schema）：
//     {"schema":"bpf-event/v1","kind":…,"observed_at":…,"value":…,"unit":…,
//     "labels":…,"artifact_ref":…,"source":…,"resource_id":…}
//     发射前用 internal/bpfevent 的共享校验器把关，任何不合规事件都不得落线。
//
//  2. 直方图产物（与事件配对，artifact_ref 相互引用）：
//     {"record":"histogram","artifact_ref":…,"kind":…,"observed_at":…,
//     "histogram":{"buckets":[{"le":…,"count":…},…]}}
//
//  3. 传感器本地记录（#8 分级遥测管道落地前的过渡通道；不属于 bpf-event 契约，
//     只在本插件 stdout 消费）：{"record":"<名称>",…}，
//     例如 proc.exit / proc.stats / probe.status（探针启停与降级原因）。
//
// 全部写入经互斥锁串行，保证单行原子性。
package emit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/tuxbuddy/manage-agent/internal/bpfevent"
)

// counter 为 artifact_ref 提供进程内单调后缀。
var counter atomic.Uint64

// Emitter 向 io.Writer 按行写出 JSON 记录。
type Emitter struct {
	mu  sync.Mutex
	w   io.Writer
	src string
	rid string
}

// New 构造 Emitter；source 与 resourceID 写入每条契约事件
// （source 默认 manage-agent/ebpf-sensor，resource_id 通常为主机名）。
func New(w io.Writer, source, resourceID string) *Emitter {
	if source == "" {
		source = bpfevent.DefaultSource
	}
	return &Emitter{w: w, src: source, rid: resourceID}
}

// Source 返回事件来源标识。
func (e *Emitter) Source() string { return e.src }

// ResourceID 返回被观测资源标识。
func (e *Emitter) ResourceID() string { return e.rid }

// writeLine 串行写出单行 JSON（自带换行）。
func (e *Emitter) writeLine(v any) error {
	buf, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("emit: marshal: %w", err)
	}
	buf = append(buf, '\n')
	e.mu.Lock()
	defer e.mu.Unlock()
	_, err = e.w.Write(buf)
	return err
}

// EventOptions 是构造契约事件时的可选字段（透传 bpfevent.EventOptions）。
type EventOptions = bpfevent.EventOptions

// EmitEvent 校验并发射一条 bpf-event/v1 事件。
// opts.Source / opts.ResourceID 为空时取 Emitter 默认值。
// 校验失败返回错误且不写出（契约事件宁缺毋滥）。
func (e *Emitter) EmitEvent(kind string, value float64, opts EventOptions) error {
	if opts.Source == "" {
		opts.Source = e.src
	}
	if opts.ResourceID == "" {
		opts.ResourceID = e.rid
	}
	event, err := bpfevent.NewEventNow(kind, value, opts)
	if err != nil {
		return fmt.Errorf("emit: build %s event: %w", kind, err)
	}
	return e.writeLine(event)
}

// EmitHistogramBatch 基于原始直方图 JSON 发射「直方图批次」事件与产物记录：
// 事件 value 取代表分位（p99，桶上界近似），完整直方图经 artifact_ref 关联。
// histogramJSON 必须是 {"buckets":[…]} 形式且满足共享桶契约。
// opts.Labels 会写入事件行（窗口、上下文切换计数、质量标记等）；
// extraArtifact 会合入产物行（如 per-CPU 分位摘要）。
// 空直方图（无样本）不发射任何行。
func (e *Emitter) EmitHistogramBatch(kind string, histogramJSON []byte, opts EventOptions, extraArtifact map[string]any) error {
	if opts.Source == "" {
		opts.Source = e.src
	}
	if opts.ResourceID == "" {
		opts.ResourceID = e.rid
	}
	// 先校验直方图，避免产物行写出一半才发现事件非法。
	obj := mustObject(histogramJSON)
	if rawBuckets, _ := obj["buckets"].([]any); len(rawBuckets) == 0 {
		return nil // 空窗口（无样本）静默跳过；桶契约禁止空 buckets
	}
	summary, err := bpfevent.HistogramSummaryOf(obj)
	if err != nil {
		return fmt.Errorf("emit: histogram for %s: %w", kind, err)
	}
	if summary.TotalCount == 0 {
		return nil
	}
	ref := newArtifactRef(kind)
	event, err := bpfevent.HistogramBatchEvent(histogramJSON, kind, bpfevent.NowRFC3339UTC(), ref)
	if err != nil {
		return fmt.Errorf("emit: build %s histogram batch: %w", kind, err)
	}
	if len(opts.Labels) > 0 {
		event["labels"] = opts.Labels
		if err := bpfevent.ValidateEventMap(event); err != nil {
			return fmt.Errorf("emit: validate %s event: %w", kind, err)
		}
	}
	// 事件行与其产物行组合成一个原子批次：先备好两行再一次写。
	eventBuf, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("emit: marshal %s event: %w", kind, err)
	}
	artifact := map[string]any{
		"record":       "histogram",
		"artifact_ref": ref,
		"kind":         kind,
		"observed_at":  event["observed_at"],
		"histogram":    obj,
	}
	for k, v := range extraArtifact {
		artifact[k] = v
	}
	artifactBuf, err := json.Marshal(artifact)
	if err != nil {
		return fmt.Errorf("emit: marshal %s histogram artifact: %w", kind, err)
	}
	batch := make([]byte, 0, len(eventBuf)+len(artifactBuf)+2)
	batch = append(batch, eventBuf...)
	batch = append(batch, '\n')
	batch = append(batch, artifactBuf...)
	batch = append(batch, '\n')
	e.mu.Lock()
	defer e.mu.Unlock()
	_, err = e.w.Write(batch)
	return err
}

// EmitSensorRecord 发射一条传感器本地记录（非 bpf-event 契约）。
func (e *Emitter) EmitSensorRecord(name string, fields map[string]any) error {
	rec := make(map[string]any, len(fields)+1)
	for k, v := range fields {
		rec[k] = v
	}
	rec["record"] = name
	return e.writeLine(rec)
}

// EmitEventArtifactBatch 原子写出「契约事件 + 产物记录」批次，用于 value 为
// 非直方图量（如计数）但需要携带直方图/明细产物的事件（如 net.tcp_retrans
// 的建连/RTT 直方图与 reset 五元组快照）。
// opts.ArtifactRef 为空时自动生成；产物行带 record=artifactName 且共享
// 事件的 artifact_ref。事件未通过契约校验时不落线。
func (e *Emitter) EmitEventArtifactBatch(kind string, value float64, opts EventOptions, artifactName string, artifact map[string]any) error {
	if opts.Source == "" {
		opts.Source = e.src
	}
	if opts.ResourceID == "" {
		opts.ResourceID = e.rid
	}
	event, err := bpfevent.NewEventNow(kind, value, opts)
	if err != nil {
		return fmt.Errorf("emit: build %s event: %w", kind, err)
	}
	ref, _ := event["artifact_ref"].(string)
	if ref == "" {
		ref = newArtifactRef(kind)
		event["artifact_ref"] = ref
	}
	eventBuf, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("emit: marshal %s event: %w", kind, err)
	}
	art := make(map[string]any, len(artifact)+3)
	for k, v := range artifact {
		art[k] = v
	}
	art["record"] = artifactName
	art["artifact_ref"] = ref
	art["observed_at"] = event["observed_at"]
	artBuf, err := json.Marshal(art)
	if err != nil {
		return fmt.Errorf("emit: marshal %s artifact: %w", kind, err)
	}
	batch := make([]byte, 0, len(eventBuf)+len(artBuf)+2)
	batch = append(batch, eventBuf...)
	batch = append(batch, '\n')
	batch = append(batch, artBuf...)
	batch = append(batch, '\n')
	e.mu.Lock()
	defer e.mu.Unlock()
	_, err = e.w.Write(batch)
	return err
}

// newArtifactRef 生成稳定的产物引用标识（kind-UTC 秒-纳秒后缀，保证窗口内唯一）。
func newArtifactRef(kind string) string {
	return fmt.Sprintf("%s-%s", kind, bpfevent.NowRFC3339UTC()) + fmt.Sprintf("-%d", counter.Add(1))
}

// mustObject 把 JSON 字节反解为对象（发射路径上已校验，失败即 bug）。
func mustObject(raw []byte) map[string]any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		panic("emit: invalid internal histogram JSON: " + err.Error())
	}
	obj, ok := v.(map[string]any)
	if !ok {
		panic("emit: internal histogram JSON is not an object")
	}
	return obj
}
