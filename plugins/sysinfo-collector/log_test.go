package main

import "testing"

func TestTailLines(t *testing.T) {
	cases := []struct {
		name    string
		content string
		n       int
		want    string
	}{
		{"short content kept as is", "a\nb\nc", 200, "a\nb\nc"},
		{"keeps only last lines", "1\n2\n3\n4\n5", 2, "4\n5"},
		{"exact boundary", "1\n2", 2, "1\n2"},
		{"trims surrounding whitespace", "\n  a\nb  \n\n", 5, "a\nb"},
		{"single line", "only", 200, "only"},
		{"non-positive n", "a\nb", 0, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := tailLines(c.content, c.n); got != c.want {
				t.Errorf("tailLines(%q, %d) = %q, want %q", c.content, c.n, got, c.want)
			}
		})
	}
}

func TestGetLog_ReportsUnavailableKernelLog(t *testing.T) {
	// 单测环境里 dmesg 通常不可用（非 root）且 /var/log/dmesg 不存在：
	// 此时应给出一条明确的 dmesg 指标，而不是空的指标组
	group := GetLog()
	if group.Name != "log" || len(group.Metrics) != 1 || group.Metrics[0].Name != "dmesg" {
		t.Fatalf("unexpected log group: %+v", group)
	}
	if group.Metrics[0].StrValue == nil || *group.Metrics[0].StrValue == "" {
		t.Errorf("dmesg metric must carry a non-empty value, got %+v", group.Metrics[0])
	}
}
