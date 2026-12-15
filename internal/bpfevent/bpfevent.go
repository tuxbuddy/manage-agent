// Package bpfevent 实现 manage-agent 与 system-monitor 共享的 BPF 事件契约
// （线格式 bpf-event/v1，源自 tuxbuddy/system-monitor PR #44 / issue #43）。
//
// 真相源：
//   - 机器可读 Schema：tuxbuddy/system-monitor docs/superpowers/specs/2026-12-12-bpf-event-schema.json
//   - 黄金向量：本包 testdata/bpf-event-vectors.json（由 scripts/sync-bpf-event-vectors.sh 同步，来源见 testdata/SOURCE.md）
//   - Rust 侧实现：tuxbuddy/system-monitor crates/monitor-core/src/probeschema.rs
//
// 两侧必须对同一份向量给出一致的判定与**相同的错误码**，否则事件在跨仓消费时
// 会分叉（同一份事件在两边一个通过一个拒绝，或拒绝原因不同）。
//
// 设计约定：
//   - 直方图批次以「单值代表 + 产物引用」承载：value = 代表分位（p99，桶上界近似），
//     完整直方图走 artifact_ref（见 manage-agent#19 第 3 条的书面结论）。
//   - 未知字段被忽略（向前兼容）；source / resource_id 为可选身份字段，不参与校验。
package bpfevent

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"
)

// SchemaID 是线格式版本标识（与 system-monitor 侧必须一致）。
const SchemaID = "bpf-event/v1"

// DefaultSource 是本仓探针产出事件的来源标识。
const DefaultSource = "manage-agent/ebpf-sensor"

// RepresentativeQuantile 是直方图批次写入 value 的代表分位。
const RepresentativeQuantile = "p99"

// EventKind 描述一类事件的 kind 与固定单位。
type EventKind struct {
	Kind        string `json:"kind"`
	Unit        string `json:"unit"`
	Description string `json:"description"`
}

// EventKinds 是共享的 kind 命名表（顺序与 system-monitor 侧一致）。
// 首批四类 + P1 扩展（VFS/页缓存、直接内存回收、内核丢包定位、中断/软中断/唤醒，
// 对应 #21/#22/#23），与 system-monitor 契约仓同批扩展；
// blockio.error 为 #44 坏盘预警扩展（出现即告警的错误计数，非窗口归一化）；
// disk.smart / memory.edac 为 #57–#59 硬件健康证据扩展（SMART 劣化与
// EDAC 纠错计数，disk-health 插件经 data_type=42 产出）；
// cpu.throttling 为 manage-service#47 节流证据扩展（cgroup cpu.stat 的
// nr_throttled/nr_periods 窗口占比，os-monitor 插件经 data_type=42 产出，
// evidence-contract §4 已登记）；
// blockio.q2g / q2d / d2c / io_size 为 #71 三段定位扩展（Q2G=进队列→获得
// 请求、Q2D=进队列→下发驱动（含 Q2G）、D2C=下发→完成，语义对齐华佗
// blk_iotrace；io_size 为首个 unit=bytes 的 kind）；
// kernel.hung_task / kernel.softlockup 为 #73 内核异常事件扩展（hung_task
// 检测器与软死锁 watchdog 事件，逐条 value=1 计数，含容器归属标签）；
// profile.oncpu 为 #84 On-CPU 采样产物契约化扩展（value=采样样本数，
// artifact_ref 指向 folded 火焰图制品）。
var EventKinds = []EventKind{
	{Kind: "sched.runqlat", Unit: "nanoseconds", Description: "运行队列等待延迟"},
	{Kind: "blockio.latency", Unit: "microseconds", Description: "块 I/O 延迟"},
	{Kind: "blockio.error", Unit: "count", Description: "块 I/O 错误"},
	{Kind: "net.tcp_retrans", Unit: "count", Description: "TCP 重传次数"},
	{Kind: "memory.oom", Unit: "count", Description: "OOM 事件次数"},
	{Kind: "vfs.read", Unit: "microseconds", Description: "VFS 读延迟"},
	{Kind: "vfs.write", Unit: "microseconds", Description: "VFS 写延迟"},
	{Kind: "vfs.open", Unit: "microseconds", Description: "文件打开延迟"},
	{Kind: "vfs.fsync", Unit: "microseconds", Description: "fsync/fdatasync 延迟"},
	{Kind: "memory.major_fault", Unit: "count", Description: "Major Page Fault 次数"},
	{Kind: "memory.direct_reclaim", Unit: "microseconds", Description: "直接内存回收(Direct Reclaim)耗时"},
	{Kind: "net.skb_drop", Unit: "count", Description: "内核协议栈丢包(kfree_skb)次数"},
	{Kind: "irq.hardirq", Unit: "microseconds", Description: "硬中断耗时"},
	{Kind: "irq.softirq", Unit: "microseconds", Description: "软中断耗时"},
	{Kind: "sched.wakeup_latency", Unit: "nanoseconds", Description: "进程唤醒延迟"},
	{Kind: "sched.migrations", Unit: "count", Description: "CPU 迁移次数"},
	{Kind: "disk.smart", Unit: "count", Description: "磁盘 SMART 劣化计数"},
	{Kind: "memory.edac", Unit: "count", Description: "EDAC 内存纠错计数"},
	{Kind: "cpu.throttling", Unit: "percent", Description: "CPU 节流占比（nr_throttled/nr_periods）"},
	{Kind: "blockio.q2g", Unit: "microseconds", Description: "块 I/O 延迟 Q2G（进队列→获得请求）"},
	{Kind: "blockio.q2d", Unit: "microseconds", Description: "块 I/O 延迟 Q2D（进队列→下发驱动）"},
	{Kind: "blockio.d2c", Unit: "microseconds", Description: "块 I/O 延迟 D2C（下发→完成）"},
	{Kind: "blockio.io_size", Unit: "bytes", Description: "块 I/O 大小分布"},
	{Kind: "kernel.hung_task", Unit: "count", Description: "内核 hungtask（任务阻塞超时）事件次数"},
	{Kind: "kernel.softlockup", Unit: "count", Description: "内核 softlockup（软死锁）事件次数"},
	{Kind: "profile.oncpu", Unit: "count", Description: "On-CPU 采样样本数（火焰图制品）"},
}

// KindOf 查 kind 对应的定义。
func KindOf(kind string) (EventKind, bool) {
	for _, k := range EventKinds {
		if k.Kind == kind {
			return k, true
		}
	}
	return EventKind{}, false
}

// Error 携带稳定错误码（与 system-monitor 侧逐字一致；勿随意改名）。
type Error struct {
	Code string
	Msg  string
}

// Error 实现 error 接口。
func (e *Error) Error() string {
	return e.Code + ": " + e.Msg
}

func newError(code, msg string) *Error {
	return &Error{Code: code, Msg: msg}
}

// ValidateEvent 校验一条 BPF 事件；错误码与 Rust 侧一一对应。
func ValidateEvent(raw []byte) error {
	obj, err := decodeObject(raw, "not_object", "事件必须是 JSON 对象")
	if err != nil {
		return err
	}
	return ValidateEventMap(obj)
}

// ValidateEventMap 校验已解析的事件对象（校验器与构造器共用同一条规则）。
func ValidateEventMap(obj map[string]any) error {
	schema, ok := obj["schema"].(string)
	if !ok {
		return newError("missing_schema", "事件缺少 schema 字段")
	}
	if schema != SchemaID {
		return newError("schema_mismatch", "schema 版本必须是 "+SchemaID)
	}
	kind, ok := obj["kind"].(string)
	if !ok {
		return newError("missing_kind", "事件缺少 kind 字段")
	}
	ek, ok := KindOf(kind)
	if !ok {
		return newError("unknown_kind", "kind 不在共享命名表内")
	}
	observedAt, ok := obj["observed_at"].(string)
	if !ok {
		return newError("missing_observed_at", "事件缺少 observed_at 字段")
	}
	if !validRFC3339UTC(observedAt) {
		return newError("bad_observed_at", "observed_at 需为 RFC3339 UTC")
	}
	value, ok := obj["value"]
	if !ok {
		return newError("missing_value", "事件缺少 value 字段")
	}
	if !isNumber(value) {
		return newError("value_not_number", "value 必须是数值")
	}
	unit, ok := obj["unit"].(string)
	if !ok {
		return newError("missing_unit", "事件缺少 unit 字段")
	}
	if unit != ek.Unit {
		return newError("unit_mismatch", "unit 与 kind 的单位不一致")
	}
	if raw, ok := obj["labels"]; ok {
		labels, isMap := raw.(map[string]any)
		if !isMap {
			return newError("bad_labels", "labels 必须是对象")
		}
		for k, val := range labels {
			if strings.TrimSpace(k) == "" {
				return newError("bad_labels", "labels 的键不能为空")
			}
			switch val.(type) {
			case string, bool:
			default:
				if !isNumber(val) {
					return newError("bad_labels", "labels 的值只能是字符串/数值/布尔")
				}
			}
		}
	}
	if raw, ok := obj["artifact_ref"]; ok && raw != nil {
		if _, isStr := raw.(string); !isStr {
			return newError("bad_artifact_ref", "artifact_ref 只能是字符串或 null")
		}
	}
	return nil
}

// ValidateHistogram 校验直方图（桶定义共享）；错误码与 Rust 侧一一对应。
func ValidateHistogram(raw []byte) error {
	obj, err := decodeObject(raw, "histogram_not_object", "直方图必须是 JSON 对象")
	if err != nil {
		return err
	}
	return ValidateHistogramMap(obj)
}

// ValidateHistogramMap 校验已解析的直方图对象。
func ValidateHistogramMap(obj map[string]any) error {
	rawBuckets, ok := obj["buckets"]
	if !ok {
		return newError("histogram_missing_buckets", "直方图缺少 buckets 数组")
	}
	buckets, ok := rawBuckets.([]any)
	if !ok {
		return newError("histogram_missing_buckets", "直方图缺少 buckets 数组")
	}
	if len(buckets) == 0 {
		return newError("histogram_empty_buckets", "直方图 buckets 不能为空")
	}
	var lastLE float64
	var lastCount uint64
	for i, b := range buckets {
		bucket, isMap := b.(map[string]any)
		if !isMap {
			return newError("histogram_bad_bucket", "桶必须是对象")
		}
		leNum, ok := bucket["le"].(json.Number)
		if !ok {
			return newError("histogram_bad_bucket", "桶缺少数值 le")
		}
		le, err := leNum.Float64()
		if err != nil {
			return newError("histogram_bad_bucket", "桶缺少数值 le")
		}
		countNum, ok := bucket["count"].(json.Number)
		if !ok {
			return newError("histogram_bad_bucket", "桶缺少非负整数 count")
		}
		// Rust 侧走 as_u64()（无符号 64 位），这里必须同样按 uint64 解析：
		// 按 int64 解析会把超过 i64::MAX 的累计计数误判成非法桶。
		count, err := strconv.ParseUint(countNum.String(), 10, 64)
		if err != nil {
			return newError("histogram_bad_bucket", "桶缺少非负整数 count")
		}
		if i > 0 {
			if le <= lastLE {
				return newError("histogram_le_not_ascending", "桶上界 le 必须严格升序")
			}
			if count < lastCount {
				return newError("histogram_count_decreasing", "累计计数不能回退")
			}
		}
		lastLE = le
		lastCount = count
	}
	return nil
}

// HistogramSummary 是直方图的分位数摘要（桶上界近似，保守不夸大）。
type HistogramSummary struct {
	Buckets    int
	TotalCount uint64
	P50        float64
	P99        float64
}

// HistogramSummaryOf 计算已解析直方图的分位数摘要。
func HistogramSummaryOf(obj map[string]any) (HistogramSummary, error) {
	if err := ValidateHistogramMap(obj); err != nil {
		return HistogramSummary{}, err
	}
	buckets, _ := obj["buckets"].([]any)
	total := uint64(0)
	if len(buckets) > 0 {
		if last, ok := buckets[len(buckets)-1].(map[string]any); ok {
			if n, ok := last["count"].(json.Number); ok {
				if v, err := strconv.ParseUint(n.String(), 10, 64); err == nil {
					total = v
				}
			}
		}
	}
	quantile := func(q float64) float64 {
		if total == 0 {
			return 0
		}
		target := uint64(math.Ceil(float64(total) * q))
		for _, b := range buckets {
			bucket, ok := b.(map[string]any)
			if !ok {
				continue
			}
			le := 0.0
			if n, ok := bucket["le"].(json.Number); ok {
				le, _ = n.Float64()
			}
			count := uint64(0)
			if n, ok := bucket["count"].(json.Number); ok {
				if v, err := strconv.ParseUint(n.String(), 10, 64); err == nil {
					count = v
				}
			}
			if count >= target {
				return le
			}
		}
		if last, ok := buckets[len(buckets)-1].(map[string]any); ok {
			if n, ok := last["le"].(json.Number); ok {
				le, _ := n.Float64()
				return le
			}
		}
		return 0
	}
	return HistogramSummary{
		Buckets:    len(buckets),
		TotalCount: total,
		P50:        quantile(0.5),
		P99:        quantile(0.99),
	}, nil
}

// HistogramBatchEvent 按共享结论构造直方图批次事件：
// value = 代表分位（p99，桶上界近似），完整直方图走 artifact_ref。
//
// 不把 buckets 内联进 value：Evidence Contract 规定 quality=valid 必须带 value，
// 内联会逼出「有直方图就没 value」的特例。
func HistogramBatchEvent(raw []byte, kind, observedAt, artifactRef string) (map[string]any, error) {
	ek, ok := KindOf(kind)
	if !ok {
		return nil, newError("unknown_kind", "kind 不在共享命名表内")
	}
	obj, err := decodeObject(raw, "histogram_not_object", "直方图必须是 JSON 对象")
	if err != nil {
		return nil, err
	}
	summary, err := HistogramSummaryOf(obj)
	if err != nil {
		return nil, err
	}
	event := map[string]any{
		"schema":      SchemaID,
		"kind":        ek.Kind,
		"observed_at": observedAt,
		"value":       summary.P99,
		"unit":        ek.Unit,
	}
	if artifactRef != "" {
		event["artifact_ref"] = artifactRef
	}
	if err := ValidateEventMap(event); err != nil {
		return nil, err
	}
	return event, nil
}

// EventOptions 是构造探针事件时的可选字段。
type EventOptions struct {
	// Source 采集来源（默认 DefaultSource）。
	Source string
	// ResourceID 被观测资源（多主机归因用）。
	ResourceID string
	// ArtifactRef 产物引用（原始事件文件 / 火焰图）。
	ArtifactRef string
	// Labels 附加标签（pid / comm / tgid 等）。
	Labels map[string]any
}

// NewEvent 构造一条符合 bpf-event/v1 的探针事件（#10–#13 的统一构造器）。
//
// kind 决定单位（与共享 kind 表绑定）；observedAt 必须是 RFC3339 UTC（秒精度）。
// source / resource_id 为可选身份字段，不参与校验，跨仓传递时由消费方优先采用。
func NewEvent(kind string, value float64, observedAt string, opts EventOptions) (map[string]any, error) {
	ek, ok := KindOf(kind)
	if !ok {
		return nil, newError("unknown_kind", "kind 不在共享命名表内")
	}
	if !validRFC3339UTC(observedAt) {
		return nil, newError("bad_observed_at", "observed_at 需为 RFC3339 UTC")
	}
	event := map[string]any{
		"schema":      SchemaID,
		"kind":        ek.Kind,
		"observed_at": observedAt,
		"value":       value,
		"unit":        ek.Unit,
	}
	if opts.Source != "" {
		event["source"] = opts.Source
	}
	if opts.ResourceID != "" {
		event["resource_id"] = opts.ResourceID
	}
	if opts.ArtifactRef != "" {
		event["artifact_ref"] = opts.ArtifactRef
	}
	if len(opts.Labels) > 0 {
		event["labels"] = opts.Labels
	}
	if err := ValidateEventMap(event); err != nil {
		return nil, err
	}
	return event, nil
}

// NewEventNow 构造探针事件，观测时刻取当前 UTC（秒精度）。
func NewEventNow(kind string, value float64, opts EventOptions) (map[string]any, error) {
	return NewEvent(kind, value, NowRFC3339UTC(), opts)
}

// NowRFC3339UTC 返回当前时刻的 RFC3339 UTC（秒精度）。
func NowRFC3339UTC() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05Z")
}

// decodeObject 解析 JSON 对象（数字用 json.Number 保留精度）。
func decodeObject(raw []byte, code, msg string) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, newError(code, msg+"（JSON 解析失败）")
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, newError(code, msg)
	}
	return obj, nil
}

// isNumber 判定是否为数值（json.Number 与 Go 原生数值都算）。
func isNumber(v any) bool {
	switch v.(type) {
	case json.Number, float64, float32, int, int32, int64, uint, uint32, uint64:
		return true
	default:
		return false
	}
}

// validRFC3339UTC 只接受 YYYY-MM-DDTHH:MM:SSZ（与 Rust 侧同口径）。
func validRFC3339UTC(s string) bool {
	if len(s) != 20 {
		return false
	}
	if s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' || s[19] != 'Z' {
		return false
	}
	num := func(part string) (int, bool) {
		for _, c := range part {
			if c < '0' || c > '9' {
				return 0, false
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return 0, false
		}
		return n, true
	}
	year, ok1 := num(s[0:4])
	month, ok2 := num(s[5:7])
	day, ok3 := num(s[8:10])
	hour, ok4 := num(s[11:13])
	minute, ok5 := num(s[14:16])
	second, ok6 := num(s[17:19])
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) {
		return false
	}
	if month < 1 || month > 12 || day < 1 || day > 31 {
		return false
	}
	if hour > 23 || minute > 59 || second > 60 {
		return false
	}
	// Rust 侧 parse_rfc3339_utc 会把时间戳换算成纪元秒并拒绝负值
	// （早于 1970 的时刻在证据契约里没有纪元秒表示），这里必须同口径拒绝。
	if daysFromCivil(year, month, day)*86400+
		int64(hour)*3600+int64(minute)*60+int64(second) < 0 {
		return false
	}
	return true
}

// daysFromCivil 计算公历日期距 1970-01-01 的天数（Howard Hinnant 算法）。
//
// 与 Rust 侧 evidence.rs 的 days_from_civil 同实现：它决定 observed_at 的
// 纪元秒下界，两侧必须完全一致，否则同一份事件在一边通过、另一边被拒。
func daysFromCivil(y, m, d int) int64 {
	if m <= 2 {
		y--
	}
	var era int64
	if y >= 0 {
		era = int64(y / 400)
	} else {
		era = int64((y - 399) / 400)
	}
	yoe := int64(y) - era*400
	var mp int64
	if m > 2 {
		mp = int64(m - 3)
	} else {
		mp = int64(m + 9)
	}
	doy := (153*mp+2)/5 + int64(d) - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + doe - 719468
}
