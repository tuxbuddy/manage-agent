package bridge

import (
	"bytes"
	"fmt"
	"io"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
)

// Sample 是从 Prometheus 文本暴露里展开出的一条样本。
type Sample struct {
	Name   string
	Labels map[string]string
	Value  float64
}

// SkipStats 记录解析期未展开（跳过）的 family 样本数：
// histogram 不展开 bucket、summary 不展开 quantile（防基数爆炸，#97 方案要点）。
type SkipStats struct {
	Histogram int
	Summary   int
}

// ParseText 用 prometheus/common/expfmt 解析 Prometheus 文本暴露格式。
//   - gauge / counter / untyped → 逐样本展开为 Sample；
//   - histogram / summary → 不展开，逐条计入 SkipStats（调用方转为
//     exporter_bridge.scrape_skipped_total{kind=...} 自观测计数，不静默）；
//   - 样本自带的时间戳被忽略：入库 TsNs 统一取抓取时刻（manage-agent
//     遥测口径，与采集时刻对齐）。
func ParseText(body []byte) ([]Sample, SkipStats, error) {
	dec := expfmt.NewDecoder(bytes.NewReader(body), expfmt.FmtText)
	var out []Sample
	var skips SkipStats
	for {
		var fam dto.MetricFamily
		err := dec.Decode(&fam)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, skips, fmt.Errorf("parse prometheus text: %w", err)
		}
		switch fam.GetType() {
		case dto.MetricType_HISTOGRAM:
			skips.Histogram += len(fam.Metric)
			continue
		case dto.MetricType_SUMMARY:
			skips.Summary += len(fam.Metric)
			continue
		}
		for _, m := range fam.Metric {
			var v float64
			switch fam.GetType() {
			case dto.MetricType_COUNTER:
				v = m.GetCounter().GetValue()
			case dto.MetricType_GAUGE:
				v = m.GetGauge().GetValue()
			default:
				v = m.GetUntyped().GetValue()
			}
			var labels map[string]string
			if n := len(m.Label); n > 0 {
				labels = make(map[string]string, n)
				for _, lp := range m.Label {
					labels[lp.GetName()] = lp.GetValue()
				}
			}
			out = append(out, Sample{Name: fam.GetName(), Labels: labels, Value: v})
		}
	}
	return out, skips, nil
}
