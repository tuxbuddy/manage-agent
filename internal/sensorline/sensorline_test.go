package sensorline

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestClassifyKinds(t *testing.T) {
	cases := []struct {
		name string
		line string
		want Kind
	}{
		{"event", `{"schema":"bpf-event/v1","kind":"sched.runqlat","observed_at":"2026-12-14T00:00:00Z","value":1,"unit":"nanoseconds"}`, KindEvent},
		{"histogram", `{"record":"histogram","artifact_ref":"r1","kind":"sched.runqlat","observed_at":"2026-12-14T00:00:00Z","histogram":{"buckets":[{"le":8,"count":3}]}}`, KindHistogram},
		{"local probe.status", `{"record":"probe.status","probe":"sched","phase":"started"}`, KindLocal},
		{"local stats", `{"record":"sched.stats","window_s":15}`, KindLocal},
		{"other json object", `{"hello":"world"}`, KindOther},
		{"non json", `plain text`, KindInvalid},
		{"json with trailing garbage", `{"record":"probe.status"} extra`, KindInvalid},
		{"json array", `[1,2,3]`, KindInvalid},
		{"empty", `   `, KindInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := Classify(tc.line)
			if rec.Kind != tc.want {
				t.Fatalf("Classify(%s).Kind = %v, want %v", tc.name, rec.Kind, tc.want)
			}
			if rec.Kind != KindInvalid && rec.Object == nil {
				t.Fatal("valid classification must expose Object")
			}
			if tc.name == "empty" && rec.Raw != "" {
				t.Fatalf("empty line Raw = %q", rec.Raw)
			}
		})
	}
}

func TestClassifyUsesJSONNumber(t *testing.T) {
	rec := Classify(`{"record":"histogram","histogram":{"buckets":[{"le":8,"count":3}]}}`)
	if rec.Kind != KindHistogram {
		t.Fatalf("kind = %v", rec.Kind)
	}
	hist := rec.Object["histogram"].(map[string]any)
	buckets := hist["buckets"].([]any)
	bucket := buckets[0].(map[string]any)
	if _, ok := bucket["le"].(json.Number); !ok {
		t.Fatalf("le type = %T, want json.Number", bucket["le"])
	}
	if _, ok := bucket["count"].(json.Number); !ok {
		t.Fatalf("count type = %T, want json.Number", bucket["count"])
	}
	if got := RecordName(rec.Object); got != "histogram" {
		t.Fatalf("RecordName = %q", got)
	}
}

func TestLineBufferFragmentedAndCRLF(t *testing.T) {
	var lines []string
	buf := NewLineBuffer(64)
	chunks := []string{
		`{"a":1}` + "\n" + `{"b":`,
		"2}\r\n",
		`{"c":3}` + "\n",
	}
	for _, chunk := range chunks {
		buf.Feed([]byte(chunk), func(line string) { lines = append(lines, line) })
	}
	want := []string{`{"a":1}`, `{"b":2}`, `{"c":3}`}
	if len(lines) != len(want) {
		t.Fatalf("lines = %q, want %q", lines, want)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("line %d = %q, want %q", i, lines[i], want[i])
		}
	}
	if buf.Truncated() != 0 {
		t.Fatalf("Truncated = %d", buf.Truncated())
	}
}

func TestLineBufferOversizedLineDroppedAndRecovers(t *testing.T) {
	var lines []string
	buf := NewLineBuffer(32)
	emit := func(line string) { lines = append(lines, line) }
	// 一行超长（中间分块到达），随后正常行必须恢复。
	buf.Feed([]byte(strings.Repeat("x", 20)), emit)
	buf.Feed([]byte(strings.Repeat("y", 20)), emit) // 累计超过 32 → 整行丢弃
	buf.Feed([]byte("tail\n"), emit)
	buf.Feed([]byte(`{"ok":true}`+"\n"), emit)
	if buf.Truncated() != 1 {
		t.Fatalf("Truncated = %d, want 1", buf.Truncated())
	}
	if len(lines) != 1 || lines[0] != `{"ok":true}` {
		t.Fatalf("lines = %q, want only recovered line", lines)
	}
	// 超长行在同一块内带换行也必须丢弃且不影响后续行。
	lines = nil
	buf.Feed([]byte(strings.Repeat("z", 40)+"\n"+`{"after":1}`+"\n"), emit)
	if buf.Truncated() != 2 {
		t.Fatalf("Truncated = %d, want 2", buf.Truncated())
	}
	if len(lines) != 1 || lines[0] != `{"after":1}` {
		t.Fatalf("lines = %q", lines)
	}
}

func TestLineBufferBoundedPendingAndIncompleteTail(t *testing.T) {
	buf := NewLineBuffer(16)
	var lines []string
	emit := func(line string) { lines = append(lines, line) }
	// 无换行长洪流：pending 不允许超过 maxLine。
	for i := 0; i < 100; i++ {
		buf.Feed([]byte(strings.Repeat("a", 16)), emit)
	}
	if len(buf.pending) > 16 {
		t.Fatalf("pending grew to %d > maxLine", len(buf.pending))
	}
	if buf.Truncated() == 0 {
		t.Fatal("oversized unterminated line must be counted as truncated")
	}
	// 超长行直到换行才恢复；换行前的内容都被丢弃。
	buf.Feed([]byte("still-dropped\n"), emit)
	buf.Feed([]byte("partial"), emit)
	if len(lines) != 0 {
		t.Fatalf("incomplete tail emitted: %q", lines)
	}
	buf.Feed([]byte("-rest\n"), emit)
	if len(lines) != 1 || lines[0] != "partial-rest" {
		t.Fatalf("lines = %q, want partial-rest", lines)
	}
}
