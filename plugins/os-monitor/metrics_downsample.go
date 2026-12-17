package main

import (
	"sort"
	"strings"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

// latestMetricsBySeries 在每个序列（指标名 + 标签集）内只保留时间戳最新的一条。
// 插件按 10s 采集、60s 推送；若把缓冲中的所有采样点全量推送，控制面的
// instance_plugin_data 与 metric_samples 会放大 6 倍写入（manage-service 还会
// 把数值指标双写两张表），导致 SQLite 快速膨胀。推送前做序列内最新值收敛。
func latestMetricsBySeries(metrics []*agent.Metric) []*agent.Metric {
	if len(metrics) == 0 {
		return metrics
	}
	latest := make(map[string]int, len(metrics))
	for i, m := range metrics {
		if m == nil {
			continue
		}
		key := metricSeriesKey(m)
		if j, ok := latest[key]; !ok || m.TsNs >= metrics[j].TsNs {
			latest[key] = i
		}
	}
	out := make([]*agent.Metric, 0, len(latest))
	for i, m := range metrics {
		if m == nil {
			continue
		}
		if latest[metricSeriesKey(m)] == i {
			out = append(out, m)
		}
	}
	return out
}

func metricSeriesKey(m *agent.Metric) string {
	if len(m.Tags) == 0 {
		return m.Name
	}
	keys := make([]string, 0, len(m.Tags))
	for k := range m.Tags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(m.Name)
	for _, k := range keys {
		b.WriteByte(0)
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(m.Tags[k])
	}
	return b.String()
}
