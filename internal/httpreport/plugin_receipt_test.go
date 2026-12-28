package httpreport

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

func TestPluginDeliveryRequiresReceipt(t *testing.T) {
	cases := []struct {
		name, body string
		ok         bool
	}{
		{"inserted", `{"code":0,"data":{"ok":true,"rows":3}}`, true},
		{"duplicate", `{"code":0,"data":{"ok":true,"rows":0}}`, true},
		{"empty", "", false},
		{"non-json", "<html>ok</html>", false},
		{"no-code", `{"data":{"ok":true,"rows":1}}`, false},
		{"null", `null`, false},
		{"no-data", `{"code":0}`, false},
		{"incomplete", `{"code":0,"data":{"ok":true}}`, false},
		{"null-count", `{"code":0,"data":{"ok":true,"rows":null}}`, false},
		{"negative", `{"code":0,"data":{"ok":true,"rows":-1}}`, false},
		{"not-ok", `{"code":0,"data":{"ok":false,"rows":1}}`, false},
		{"bizerr", `{"code":1007,"data":{"ok":true,"rows":1}}`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, c.body) }))
			defer s.Close()
			cli, err := NewClient(config.ControlPlaneConfig{BaseURL: s.URL})
			if err != nil {
				t.Fatal(err)
			}
			err = cli.UploadPluginData(context.Background(), 7, []byte("probe"))
			if (err == nil) != c.ok {
				t.Fatalf("accepted=%v, want %v", err == nil, c.ok)
			}
		})
	}
}

func TestReplayKeepsOriginalUntilPluginReceipt(t *testing.T) {
	const data = "original event"
	var n atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != data || r.URL.Path != "/api/v1/agents/7/plugin-data" {
			t.Error("changed payload")
		}
		switch n.Add(1) {
		case 1:
			w.WriteHeader(http.StatusBadGateway)
		case 2:
			w.WriteHeader(http.StatusOK)
		default:
			_, _ = io.WriteString(w, `{"code":0,"data":{"ok":true,"rows":0}}`)
		}
	}))
	defer s.Close()
	cli, err := NewClient(config.ControlPlaneConfig{BaseURL: s.URL})
	if err != nil {
		t.Fatal(err)
	}
	spool, err := newTelemetrySpool(t.TempDir(), TelemetrySpoolLimits{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := spool.push(tierEvents, []byte(data), 42); err != nil {
		t.Fatal(err)
	}
	reporter := PluginReporter{agentID: func() uint64 { return 7 }, client: cli, uploadDeadline: time.Second * 5, spool: spool}
	for attempt := 1; attempt <= 3; attempt++ {
		ok := reporter.replayOne(tierEvents)
		path, b, err := spool.pop(tierEvents)
		if ok != (attempt == 3) || err != nil || (attempt < 3 && (path == "" || string(b) != data)) || (attempt == 3 && path != "") {
			t.Fatalf("attempt=%d ok=%v file=%v err=%v", attempt, ok, path != "", err)
		}
	}
	if reporter.replayOne(tierEvents) || n.Load() != 3 {
		t.Fatal("unexpected replay")
	}
}
