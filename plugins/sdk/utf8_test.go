package sdk

import (
	"testing"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

func TestSanitizeProtoUTF8MetricsData(t *testing.T) {
	bad := string([]byte{'b', 'a', 'd', 0xff, 0xfe})
	md := &agent.MetricsData{
		Groups: []*agent.MetricGroup{{
			Name: bad,
			Metrics: []*agent.Metric{{
				Name:     "disk_health.status",
				StrValue: &bad,
				Tags:     map[string]string{bad: bad, "ok": "ok"},
			}},
		}},
	}
	if _, err := proto.Marshal(md); err == nil {
		t.Fatal("proto.Marshal should reject invalid UTF-8 before sanitize")
	}
	sanitizeProtoUTF8(md)
	raw, err := proto.Marshal(md)
	if err != nil {
		t.Fatalf("proto.Marshal after sanitize: %v", err)
	}
	var got agent.MetricsData
	if err := proto.Unmarshal(raw, &got); err != nil {
		t.Fatalf("proto.Unmarshal: %v", err)
	}
	if len(got.Groups) != 1 || len(got.Groups[0].Metrics) != 1 {
		t.Fatalf("unexpected structure: %+v", got.Groups)
	}
	if !utf8.ValidString(got.Groups[0].Name) || !utf8.ValidString(got.Groups[0].Metrics[0].GetStrValue()) {
		t.Fatal("sanitized strings are not valid UTF-8")
	}
	for k, v := range got.Groups[0].Metrics[0].Tags {
		if !utf8.ValidString(k) || !utf8.ValidString(v) {
			t.Fatalf("sanitized tag invalid: %q=%q", k, v)
		}
	}
}
