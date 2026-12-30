package httpreport

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

func TestConflictingUploadReceipts(t *testing.T) {
	for _, tc := range []struct {
		name, body, marker string
		status             int
	}{
		{"two_codes", `{"code":1007,"code":0,"data":{"accepted":2}}`, "", 200},
		{"two_data", `{"code":0,"data":{"accepted":0},"DATA":{"accepted":2}}`, "", 200},
		{"escaped_count", `{"code":0,"data":{"accepted":0,"\u0061ccepted":2}}`, "", 200},
		{"conflicting_sums", `{"code":0,"data":{"accepted":2,"inserted":0,"INSERTED":2,"deduplicated":0}}`, "", 200},
		{"bad_flag", `{"code":0,"data":{"accepted":2,"inserted":2,"deduplicated":0,"replay_protected":"false"}}`, "", 200},
		{"null_flag", `{"code":0,"data":{"accepted":2,"inserted":2,"deduplicated":0,"replay_protected":null}}`, "", 200},
		{"unprotected_replay", `{"code":0,"data":{"accepted":2,"inserted":0,"deduplicated":2,"replay_protected":false}}`, "", 200},
		{"accepted_but_refused", `{"code":0,"data":{"accepted":2}}`, "X-Manage-Ingest", 200},
		{"foreign_refusal", `{"code":0,"data":{"accepted":2}}`, "X-Manage-Heartbeat", 200},
		{"mixed_failure", `{"code":0,"code":1007}`, "X-Manage-Ingest", 503},
		{"claims_written", `{"code":1007,"data":{"accepted":2}}`, "X-Manage-Ingest", 503},
		{"oversize", `{"code":0,"data":{"accepted":2}}` + strings.Repeat(" ", 4<<20) + "{}", "", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.marker != "" {
					w.Header().Set(tc.marker, "refused")
					w.Header().Set("Retry-After", "1")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			c, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL, AgentToken: "test"})
			if err != nil {
				t.Fatal(err)
			}
			var q metricQueue
			n, err := q.submit(t.Context(), 7, queueSamples(0, 2), c.UploadMetrics)
			var status *httpStatusError
			if tc.status == 503 && (!errors.As(err, &status) || status.StatusCode() != 503) {
				t.Fatal("lost HTTP status")
			}
			if err == nil || n != 0 || !q.retryAt.IsZero() || q.uncertain != 2 || len(q.pending) != 2 {
				t.Fatal("ambiguous response settled a request", err)
			}
		})
	}
}

func TestConflictingHeartbeatRefusalBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Manage-Heartbeat", "refused")
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(503)
		_, _ = io.WriteString(w, `{"code":0,"CODE":1007}`)
	}))
	defer srv.Close()
	c, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL, AgentToken: "test"})
	if err != nil {
		t.Fatal(err)
	}
	var status *httpStatusError
	if err = c.Heartbeat(t.Context(), 7, "test"); !errors.As(err, &status) || status.heartbeatRetry != 0 {
		t.Fatal("ambiguous heartbeat retried", err)
	}
}
