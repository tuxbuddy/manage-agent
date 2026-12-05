package main

import (
	"testing"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
)

// pbMetricAlias 是 pb.Metric 的别名, 仅用于缩短测试代码中的类型签名。
type pbMetricAlias = pb.Metric

func TestIsPrintableSysctlValue(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want bool
	}{
		{"empty", "", true},
		{"ascii", "kernel.hostname", true},
		{"utf8_chinese", "测试值", true},
		{"with_newline", "line1\nline2", true},
		{"with_tab", "a\tb", true},
		{"with_cr", "a\rb", true},
		{"with_nul", "abc\x00def", false},
		{"with_bell", "abc\x07def", false},
		{"with_esc", "abc\x1bdef", false},
		{"invalid_utf8", "\xff\xfe\xfd", false},
		{"truncated_utf8", "\xc3\x28", false}, // 非法 2 字节序列
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := isPrintableSysctlValue(c.in)
			if got != c.want {
				t.Fatalf("isPrintableSysctlValue(%q) = %v, want %v", c.in, got, c.want)
			}
		})
	}
}

func TestParseSysArgs_Basic(t *testing.T) {
	output := "kernel.hostname = myhost\nkernel.osrelease = 5.10.0\n"
	metrics := parseSysArgs(output)
	if len(metrics) != 2 {
		t.Fatalf("expect 2 metrics, got %d", len(metrics))
	}
	want := map[string]string{
		"kernel.hostname":  "myhost",
		"kernel.osrelease": "5.10.0",
	}
	for _, m := range metrics {
		if m.StrValue == nil {
			t.Fatalf("StrValue is nil")
		}
		key := *m.StrValue
		val := m.Tags["val"]
		if w, ok := want[key]; !ok {
			t.Fatalf("unexpected key: %q", key)
		} else if w != val {
			t.Fatalf("key=%q got val=%q want=%q", key, val, w)
		}
	}
}

func TestParseSysArgs_DuplicateKeyJoinedByNewline(t *testing.T) {
	output := "net.ipv4.conf.all.rp_filter = 1\nnet.ipv4.conf.all.rp_filter = 2\n"
	metrics := parseSysArgs(output)
	if len(metrics) != 1 {
		t.Fatalf("expect 1 merged metric, got %d", len(metrics))
	}
	got := metrics[0].Tags["val"]
	if got != "1\n2" {
		t.Fatalf("expect merged val %q, got %q", "1\n2", got)
	}
}

// findMetric 在 metrics 切片中按 key (即 StrValue) 查找匹配的 metric, 找不到返回 nil。
func findMetric(metrics []*pbMetricAlias, key string) *pbMetricAlias {
	for _, m := range metrics {
		if m.StrValue != nil && *m.StrValue == key {
			return m
		}
	}
	return nil
}

func TestParseSysArgs_BinaryValueReplacedByPlaceholder(t *testing.T) {
	// 含 NUL 字节的 value 应被替换为占位符 UnReadableHexVal, 而不是丢弃
	output := "kernel.hostname = myhost\nkernel.weird = abc\x00def\n"
	metrics := parseSysArgs(output)
	if len(metrics) != 2 {
		t.Fatalf("expect 2 metrics (binary value replaced, not dropped), got %d", len(metrics))
	}
	weird := findMetric(metrics, "kernel.weird")
	if weird == nil {
		t.Fatalf("expect kernel.weird to be kept")
	}
	if got := weird.Tags["val"]; got != "UnReadableHexVal" {
		t.Fatalf("expect val=UnReadableHexVal, got %q", got)
	}
}

func TestParseSysArgs_InvalidUTF8ValueReplacedByPlaceholder(t *testing.T) {
	// 含非 UTF-8 字节序列的 value 应被替换为占位符
	output := "kernel.hostname = myhost\nkernel.bad = \xff\xfe\xfd\n"
	metrics := parseSysArgs(output)
	if len(metrics) != 2 {
		t.Fatalf("expect 2 metrics, got %d", len(metrics))
	}
	bad := findMetric(metrics, "kernel.bad")
	if bad == nil {
		t.Fatalf("expect kernel.bad to be kept")
	}
	if got := bad.Tags["val"]; got != "UnReadableHexVal" {
		t.Fatalf("expect val=UnReadableHexVal, got %q", got)
	}
}

func TestParseSysArgs_DuplicateKeyMixedNormalAndBinary(t *testing.T) {
	// 同名 key, 一个普通值, 一个二进制值, 应按出现顺序用 \n 拼接, 二进制值替换为占位符
	output := "k = ok\nk = abc\x00def\n"
	metrics := parseSysArgs(output)
	if len(metrics) != 1 {
		t.Fatalf("expect 1 merged metric, got %d", len(metrics))
	}
	want := "ok\nUnReadableHexVal"
	if got := metrics[0].Tags["val"]; got != want {
		t.Fatalf("expect merged val %q, got %q", want, got)
	}
}

func TestParseSysArgs_Empty(t *testing.T) {
	if metrics := parseSysArgs(""); len(metrics) != 0 {
		t.Fatalf("expect 0 metric on empty input, got %d", len(metrics))
	}
}

func TestParseSysArgs_LineWithoutEqual(t *testing.T) {
	// 没有 '=' 的行应被忽略
	output := "this is not a kv line\nkernel.hostname = myhost\n"
	metrics := parseSysArgs(output)
	if len(metrics) != 1 {
		t.Fatalf("expect 1 metric, got %d", len(metrics))
	}
}

func TestParseSysArgs_ValueContainsEqualSign(t *testing.T) {
	// value 中含有 '=' 时应保留完整 value
	output := "key = a=b=c\n"
	metrics := parseSysArgs(output)
	if len(metrics) != 1 {
		t.Fatalf("expect 1 metric, got %d", len(metrics))
	}
	if got := metrics[0].Tags["val"]; got != "a=b=c" {
		t.Fatalf("expect val=a=b=c, got %q", got)
	}
}
