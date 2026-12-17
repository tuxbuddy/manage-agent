package relay

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestOpenResultClassificationBounded(t *testing.T) {
	if got := normalizeOpenResultCode(""); got != ErrCodeUnreachable {
		t.Errorf("empty code normalized to %q, want %q", got, ErrCodeUnreachable)
	}
	if got := normalizeOpenResultCode("peer-custom-error"); got != ErrCodeBadRequest {
		t.Errorf("unknown code normalized to %q, want %q", got, ErrCodeBadRequest)
	}
	if got := normalizeOpenResultCode(ErrCodeDenied); got != ErrCodeDenied {
		t.Errorf("known code changed to %q", got)
	}
	seen := map[string]bool{}
	for _, code := range OpenResultCodes() {
		if seen[code] {
			t.Errorf("duplicate open result code %q", code)
		}
		seen[code] = true
	}
	if len(seen) != openResultCount {
		t.Errorf("open result codes = %d, want %d", len(seen), openResultCount)
	}
}

func TestTruncateLogFieldBoundAndUTF8Safe(t *testing.T) {
	long := strings.Repeat("中", 200)
	got := truncateLogField(long)
	if len(got) > logFieldLimit {
		t.Fatalf("truncated length = %d, want <= %d", len(got), logFieldLimit)
	}
	if !utf8.ValidString(got) {
		t.Fatal("truncateLogField produced invalid UTF-8")
	}
	if short := truncateLogField("short"); short != "short" {
		t.Fatalf("short field changed: %q", short)
	}
}

func TestYamuxConfigAcceptBacklog(t *testing.T) {
	cases := []struct {
		maxStreams int64
		want       int
	}{
		{1024, 2048},
		{0, 2048},
		{100, 2048},
		{16384, 32768},
		{100000, 65536},
	}
	for _, tc := range cases {
		cfg := yamuxConfig(tc.maxStreams)
		if cfg.AcceptBacklog != tc.want {
			t.Errorf("maxStreams=%d AcceptBacklog=%d, want %d", tc.maxStreams, cfg.AcceptBacklog, tc.want)
		}
	}
}

func TestOpenRejectedLogSamplingPerSecond(t *testing.T) {
	n := &Node{}
	allowed := 0
	for i := 0; i < logSamplePerSecond+5; i++ {
		if n.allowOpenLog() {
			allowed++
		}
	}
	if allowed != logSamplePerSecond {
		t.Fatalf("allowed %d logs in one window, want %d", allowed, logSamplePerSecond)
	}
}
