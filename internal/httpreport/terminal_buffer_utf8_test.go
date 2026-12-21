package httpreport

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSyncBufferTruncationKeepsValidUTF8(t *testing.T) {
	var b syncBuffer
	if _, err := b.Write(bytes.Repeat([]byte("a"), terminalMaxOutBuffer-1)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("中文")); err != nil {
		t.Fatal(err)
	}
	out := b.Drain()
	if !utf8.ValidString(out) {
		t.Fatalf("drained buffer is not valid UTF-8 (len=%d)", len(out))
	}
	if !strings.Contains(out, "输出超出会话缓冲上限") {
		t.Fatalf("missing truncation marker")
	}
	if len(out) > terminalMaxOutBuffer+256 {
		t.Fatalf("drained buffer unexpectedly large: %d", len(out))
	}
}

func TestTrimIncompleteUTF8TailBoundaries(t *testing.T) {
	full := []byte("中")
	for cut := 1; cut < len(full); cut++ {
		got := trimIncompleteUTF8Tail(full[:cut])
		if len(got) != 0 {
			t.Fatalf("cut=%d: got %q, want empty", cut, got)
		}
	}
	if got := trimIncompleteUTF8Tail(full); string(got) != "中" {
		t.Fatalf("complete rune changed: %q", got)
	}
	if got := trimIncompleteUTF8Tail([]byte("a\xff")); string(got) != "a\xff" {
		t.Fatalf("invalid non-cut bytes changed: %q", got)
	}
}
