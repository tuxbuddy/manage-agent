package bridge

import (
	"math"
	"strings"
	"testing"
)

const sampleText = `# HELP http_requests_total Total number of HTTP requests.
# TYPE http_requests_total counter
http_requests_total{method="post",code="200"} 1027
http_requests_total{method="post",code="400"} 3
# TYPE load_latency gauge
load_latency 0.25
# TYPE untyped_thing untyped
untyped_thing -12.5
# TYPE weird_labels gauge
weird_labels{quoted="\"escaped\"",backslash="c:\\path",empty=""} NaN
# TYPE pinned gauge
pinned +Inf
# HELP http_request_duration_seconds A histogram.
# TYPE http_request_duration_seconds histogram
http_request_duration_seconds_bucket{le="0.1"} 100
http_request_duration_seconds_bucket{le="0.5"} 200
http_request_duration_seconds_bucket{le="+Inf"} 350
http_request_duration_seconds_sum 1500.5
http_request_duration_seconds_count 350
# TYPE rpc_duration_seconds summary
rpc_duration_seconds{quantile="0.5"} 0.05
rpc_duration_seconds{quantile="0.9"} 0.12
rpc_duration_seconds_sum 42
rpc_duration_seconds_count 10
`

func TestParseText(t *testing.T) {
	samples, skips, err := ParseText([]byte(sampleText))
	if err != nil {
		t.Fatalf("ParseText error: %v", err)
	}
	// histogram/summary 不展开：expfmt 解析器把 bucket/sum/count（及
	// quantile）行合并为单条序列，跳过计数按序列数（1 条 histogram +
	// 1 条 summary），bucket/quantile 基数完全不进结果。
	if skips.Histogram != 1 || skips.Summary != 1 {
		t.Errorf("skips = %+v, want histogram=1 summary=1", skips)
	}
	get := func(name string) []Sample {
		var out []Sample
		for _, s := range samples {
			if s.Name == name {
				out = append(out, s)
			}
		}
		return out
	}
	if len(get("http_request_duration_seconds_bucket")) != 0 {
		t.Errorf("histogram buckets must not be unrolled")
	}
	reqs := get("http_requests_total")
	if len(reqs) != 2 {
		t.Fatalf("http_requests_total samples = %d, want 2", len(reqs))
	}
	if reqs[0].Value != 1027 || reqs[1].Value != 3 {
		t.Errorf("counter values wrong: %v %v", reqs[0].Value, reqs[1].Value)
	}
	if reqs[0].Labels["method"] != "post" || reqs[0].Labels["code"] != "200" {
		t.Errorf("counter labels wrong: %v", reqs[0].Labels)
	}
	if v := get("load_latency"); len(v) != 1 || v[0].Value != 0.25 {
		t.Errorf("gauge sample wrong: %v", v)
	}
	if v := get("untyped_thing"); len(v) != 1 || v[0].Value != -12.5 {
		t.Errorf("untyped sample wrong: %v", v)
	}
	w := get("weird_labels")
	if len(w) != 1 {
		t.Fatalf("weird_labels missing")
	}
	if w[0].Labels["quoted"] != `"escaped"` || w[0].Labels["backslash"] != `c:\path` ||
		w[0].Labels["empty"] != "" {
		t.Errorf("escaped labels wrong: %v", w[0].Labels)
	}
	if !math.IsNaN(w[0].Value) {
		t.Errorf("NaN value not preserved: %v", w[0].Value)
	}
	if v := get("pinned"); len(v) != 1 || !math.IsInf(v[0].Value, +1) {
		t.Errorf("+Inf value not preserved: %v", v)
	}
}

func TestParseTextMalformed(t *testing.T) {
	_, _, err := ParseText([]byte("this is not prometheus text\n"))
	if err == nil {
		t.Fatalf("ParseText(malformed) = nil error, want error")
	}
	if !strings.Contains(err.Error(), "parse prometheus text") {
		t.Errorf("error text lacks context: %v", err)
	}
}

func TestParseTextEmpty(t *testing.T) {
	samples, skips, err := ParseText(nil)
	if err != nil || len(samples) != 0 || skips.Histogram != 0 {
		t.Errorf("ParseText(empty) = %v %v %v", samples, skips, err)
	}
}
