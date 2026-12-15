package bridge

import "regexp"

// Policy 是单个 exporter 实例的指标策略：
//   - MetricAllow/MetricDeny 名字正则链（deny 优先；allow 空 = 全放行）；
//   - LabelDeny 标签名正则链（命中即从 Tags 剔除，标签有界）；
//   - MaxSeries 单轮导出序列硬上限（超限截断，累计 dropped 计数，不静默）。
type Policy struct {
	allow     []*regexp.Regexp
	deny      []*regexp.Regexp
	labelDeny []*regexp.Regexp
	maxSeries int
}

// NewPolicy 编译正则链；坏正则返回错误（实例按 bad_metric_filter 拒绝）。
func NewPolicy(allow, deny, labelDeny []string, maxSeries int) (*Policy, error) {
	p := &Policy{maxSeries: maxSeries}
	var err error
	if p.allow, err = compileRegexes(allow); err != nil {
		return nil, err
	}
	if p.deny, err = compileRegexes(deny); err != nil {
		return nil, err
	}
	if p.labelDeny, err = compileRegexes(labelDeny); err != nil {
		return nil, err
	}
	return p, nil
}

// AllowName 判定指标名是否放行：deny 命中即拒；allow 非空需命中其一。
func (p *Policy) AllowName(name string) bool {
	for _, re := range p.deny {
		if re.MatchString(name) {
			return false
		}
	}
	if len(p.allow) == 0 {
		return true
	}
	for _, re := range p.allow {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

// FilterLabels 按 label_deny 剔除标签；无 deny 规则时原样返回（免拷贝）。
func (p *Policy) FilterLabels(labels map[string]string) map[string]string {
	if len(labels) == 0 || len(p.labelDeny) == 0 {
		return labels
	}
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		if p.labelDenied(k) {
			continue
		}
		out[k] = v
	}
	return out
}

func (p *Policy) labelDenied(name string) bool {
	for _, re := range p.labelDeny {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

// Truncator 是单轮抓取的 max_series 硬上限闸门：kept < limit 放行并计数，
// 超限全部拒绝并累计 Dropped（调用方转为 dropped_total 自观测计数）。
// limit <= 0 视为不设限。
type Truncator struct {
	limit   int
	kept    int
	Dropped int
}

// NewTruncator 构造闸门。
func NewTruncator(limit int) *Truncator { return &Truncator{limit: limit} }

// Allow 判定下一条序列是否放行。
func (t *Truncator) Allow() bool {
	if t.limit <= 0 {
		return true
	}
	if t.kept < t.limit {
		t.kept++
		return true
	}
	t.Dropped++
	return false
}
