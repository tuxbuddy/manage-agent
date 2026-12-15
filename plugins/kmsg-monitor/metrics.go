package main

import (
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/kmsg-monitor/rules"
	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// kmsg-monitor 指标名（集中定义：字典对账 dictionary_test.go 与 worker 引
// 用同一来源，避免名字漂移）。前缀 kmsg_monitor 与 kernel-monitor /
// os-monitor 的分组口径一致。
//
// 出口边界（#89 D2）：事件面（kernel.log_pattern）为**本地记录 + 结构化
// 日志**——该 kind 未走 bpf-event/v1 共享命名表四文件同步（internal/
// bpfevent EventKinds 与控制面 ingest 白名单均未在册），不发 data_type=42，
// 不伪造已接通；本组指标经 SDK 指标通道（已接通）承载命中/抑制/覆盖度。
const (
	// MetricRuleHitsTotal 窗口内规则命中行数（累计 counter），tags: rule。
	MetricRuleHitsTotal = "kmsg_monitor.rule_hits_total"
	// MetricRuleEmittedTotal 冷却/上限后实际发射的事件数（累计 counter），
	// tags: rule。
	MetricRuleEmittedTotal = "kmsg_monitor.rule_emitted_total"
	// MetricRuleSuppressedTotal 冷却窗口内被抑制的命中数（累计 counter），
	// tags: rule。
	MetricRuleSuppressedTotal = "kmsg_monitor.rule_suppressed_total"
	// MetricRoundOverflowTotal 单轮事件上限截掉的命中数（累计 counter）。
	MetricRoundOverflowTotal = "kmsg_monitor.round_overflow_total"
	// MetricScanRecords 本轮实际扫描的记录数（gauge，下界语义）。
	MetricScanRecords = "kmsg_monitor.scan_records"
	// MetricScanBytes 本轮实际扫描的字节数（gauge，下界语义）。
	MetricScanBytes = "kmsg_monitor.scan_bytes"
	// MetricScanTruncated 本轮是否触达扫描上限（1/0；计数按下界如实标注）。
	MetricScanTruncated = "kmsg_monitor.scan_truncated"
	// MetricScanUnsupported /dev/kmsg 是否不可读（1/0；不可读时
	// scan_error 文本指标同时出现，镜像 os_monitor.collector.error 口径）。
	MetricScanUnsupported = "kmsg_monitor.scan_unsupported"
	// MetricScanError 最近一次 /dev/kmsg 不可读的结构化原因（文本值指标，
	// 出现即代表 unsupported）。
	MetricScanError = "kmsg_monitor.scan_error"
)

// eventSampleLen 是事件/日志携带的行文本样本长度上限（防产物膨胀；
// 与 disk-health kmsgSampleLen 同量级）。
const eventSampleLen = 200

// truncText 截断行文本样本（如实截断，不伪造完整行）。
func truncText(s string) string {
	if len(s) > eventSampleLen {
		return s[:eventSampleLen]
	}
	return s
}

// Event 是一次规则命中产出的本地事件（结构化日志记录面）。
type Event struct {
	Kind       string // 事件 kind：kernel.log_pattern（契约面待接线，见 README）
	Rule       string
	Severity   string
	ObservedAt string // RFC3339 墙钟（由记录单调时钟与 /proc/uptime 折算）
	RecordTSUS int64  // kmsg 头部单调时间戳（微秒，原始保留）
	Text       string // 截断后的行样本
}

// roundAgg 是单轮扫描的聚合结论（进指标面）。
type roundAgg struct {
	hits      map[string]int64 // rule -> 窗口内原始命中数
	emitted   map[string]int64 // rule -> 本轮发射事件数
	overflow  int64            // 本轮被单轮上限截掉的命中数
	unsupport bool             // /dev/kmsg 不可读
	reason    string           // 不可读原因
	records   int64
	bytes     int64
	truncated bool
}

// newRoundAgg 构造空聚合。
func newRoundAgg() roundAgg {
	return roundAgg{hits: map[string]int64{}, emitted: map[string]int64{}}
}

// eventTagRule 是事件/指标的规则标签键。
const tagRule = "rule"

// compileRules 把配置（或内置默认）规则集编译成引擎：坏规则逐条结构化
// 记日志（不打断好规则）；全坏 → 零规则（引擎无规则不误报）。
func compileRules(specs []rules.Spec) *rules.Engine {
	compiled, errs := rules.Compile(specs)
	for _, err := range errs {
		logRuleError(err)
	}
	return rules.NewEngine(compiled)
}

// buildRoundMetrics 把单轮聚合结论组装成指标（累计 counter 语义：自进程
// 启动的累计值；控制面按需 rate）。unsupported 轮不发命中类指标。
func buildRoundMetrics(agg roundAgg, totalHits, totalEmitted, totalSuppressed map[string]int64, tsNs uint64) []*agent.Metric {
	var metrics []*agent.Metric
	push := func(name string, v float64, tags map[string]string) {
		metrics = append(metrics, &agent.Metric{Name: name, NumValue: &v, TsNs: tsNs, Tags: tags})
	}
	if agg.unsupport {
		push(MetricScanUnsupported, 1, nil)
		if agg.reason != "" {
			reason := truncText(agg.reason)
			metrics = append(metrics, &agent.Metric{
				Name: MetricScanError, StrValue: &reason, TsNs: tsNs,
			})
		}
		return metrics
	}
	for rule, total := range totalHits {
		push(MetricRuleHitsTotal, float64(total), map[string]string{tagRule: rule})
	}
	for rule, total := range totalEmitted {
		push(MetricRuleEmittedTotal, float64(total), map[string]string{tagRule: rule})
	}
	for rule, total := range totalSuppressed {
		push(MetricRuleSuppressedTotal, float64(total), map[string]string{tagRule: rule})
	}
	push(MetricRoundOverflowTotal, float64(agg.overflow), nil)
	push(MetricScanRecords, float64(agg.records), nil)
	push(MetricScanBytes, float64(agg.bytes), nil)
	tv := 0.0
	if agg.truncated {
		tv = 1
	}
	push(MetricScanTruncated, tv, nil)
	push(MetricScanUnsupported, 0, nil)
	return metrics
}

// formatObservedAt 用记录单调时间戳折算墙钟：wall = now - (uptime -
// ts/1e6)；uptime 不可得时退化为当前墙钟（如实标注精度边界）。
func formatObservedAt(now time.Time, uptimeOK bool, uptimeSec float64, tsUS int64) string {
	base := now
	if uptimeOK {
		base = now.Add(-time.Duration((uptimeSec - float64(tsUS)/1e6) * float64(time.Second)))
	}
	return base.UTC().Format(time.RFC3339)
}
