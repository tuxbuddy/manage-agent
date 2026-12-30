package httpreport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
)

func TestHostUploadOutcomeSequence(t *testing.T) {
	for _, disk := range []bool{true, false} {
		t.Run(fmt.Sprintf("disk=%v", disk), func(t *testing.T) {
			var sends atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer r.Body.Close()
				_, _ = io.Copy(io.Discard, r.Body)
				switch sends.Add(1) {
				case 1:
					w.Header().Set("X-Manage-Ingest", "refused")
					w.Header().Set("Retry-After", "60")
					w.WriteHeader(503)
					_, _ = io.WriteString(w, `{"code":1007,"message":"private first payload"}`)
				case 2:
					w.Header().Set("X-Manage-Ingest", "refused")
					w.Header().Add("Retry-After", "1")
					w.Header().Add("Retry-After", "2")
					w.WriteHeader(503)
					_, _ = io.WriteString(w, `{"code":1007,"message":"private next payload"}`)
				default:
					_, _ = io.WriteString(w, `{"code":0,"data":{"accepted":4,"inserted":0,"deduplicated":4,"replay_protected":true}}`)
				}
			}))
			defer srv.Close()
			client, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL, AgentToken: "private"})
			if err != nil {
				t.Fatal(err)
			}
			q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{Disabled: !disk})
			if q.snapshot().LastUpload != nil {
				t.Fatal("unobserved result at initialization")
			}
			var prior []*heartbeat.UploadOutcome
			for i, expected := range []string{"refused", "unknown", "acknowledged"} {
				var rows []MetricSample
				if i == 0 {
					rows = queueSamples(0, 4)
				}
				n, err := hostCycle(t, q, 7, rows, client.UploadMetrics)
				s := q.snapshot()
				result := s.LastUpload
				if n != 0 || (err == nil) != (i == 2) || result == nil || result.At <= 0 || result.Samples != 4 || result.Outcome != expected {
					t.Fatal(i, n, err, result)
				}
				if i < 2 {
					if s.UsedEntries != 4 || s.LastAckAt != 0 || s.ReplayedTotal != 0 {
						t.Fatal("unconfirmed packet was settled", s)
					}
				} else if s.UsedEntries != 0 || s.LastAckAt != result.At || s.ReplayedTotal != 4 {
					t.Fatal("acknowledgement missing", s)
				}
				b, err := json.Marshal(s)
				if err != nil || strings.Contains(string(b), "private") || !strings.Contains(string(b), `"last_upload"`) {
					t.Fatal("outcome must contain only bounded fields")
				}
				prior = append(prior, result)
				if i == 0 {
					if q.retryAt.IsZero() {
						t.Fatal("explicit refusal was not honored")
					}
					q.retryAt = time.Time{} // Advance only the fixture's backoff.
				}
			}
			if sends.Load() != 3 || prior[0].Outcome != "refused" || prior[1].Outcome != "unknown" {
				t.Fatal("published snapshots changed")
			}
			_, err = hostCycle(t, q, 18, nil, acceptHost)
			if err != nil || q.snapshot().LastUpload != nil || q.snapshot().LastAckAt != 0 {
				t.Fatal("old request visible under new registration", err)
			}
		})
	}
}

func TestMetricCanceledFallbackAtCapacity(t *testing.T) {
	keep := queueSamples(0, maxPendingSamples)
	prefix := append([]MetricSample(nil), keep[:maxMetricUpload]...)
	q := metricQueue{owner: 15, pending: keep, uncertain: maxMetricUpload, retryAt: time.Now().Add(time.Minute)}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	n, err := q.submit(ctx, 15, queueSamples(maxPendingSamples, 7), func(context.Context, uint64, []MetricSample) error {
		t.Fatal("unexpected transport")
		return nil
	})
	if !errors.Is(err, context.Canceled) || n != 7 || len(q.pending) != maxPendingSamples || q.uncertain != maxMetricUpload ||
		!reflect.DeepEqual(q.pending[:q.uncertain], prefix) || !reflect.DeepEqual(q.pending[len(q.pending)-7:], queueSamples(maxPendingSamples, 7)) {
		t.Fatal("cancellation lost an uncertain prefix or evictions", n, err)
	}
}

func TestMetricCanceledBetweenPackets(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{Disabled: true})
	fresh := queueSamples(0, maxMetricUpload+18)
	sent := 0
	n, err := q.cycle(ctx, 12, fresh, func() uint64 { return 12 }, func(_ context.Context, _ uint64, rows []MetricSample) error {
		if sent != 0 {
			t.Fatal("request started after cancellation")
		}
		sent = len(rows)
		cancel()
		return nil
	}, time.Now().Add(time.Minute))
	s := q.snapshot()
	if n != 0 || !errors.Is(err, context.Canceled) || sent == 0 || s.LastUpload == nil || s.LastUpload.Outcome != "acknowledged" || s.LastUpload.Samples != sent ||
		s.LastAckAt == 0 || s.ReplayedTotal != 0 || q.memory.uncertain != 0 || !reflect.DeepEqual(q.memory.pending, fresh[sent:]) {
		t.Fatal("partial acknowledgement after cancellation", n, err, s)
	}
}

func TestHostUploadOutcomeUnchangedWithoutAttempt(t *testing.T) {
	q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{Disabled: true})
	_, err := hostCycle(t, q, 15, queueSamples(0, 3), noReply)
	first := q.snapshot()
	if err == nil || first.LastUpload == nil || first.LastUpload.Outcome != "unknown" {
		t.Fatal(first, err)
	}
	q.retryAt = time.Now().Add(30 * time.Minute)
	_, err = hostCycle(t, q, 15, queueSamples(3, 2), acceptHost)
	current := q.snapshot()
	if err != nil || current.LastUpload != first.LastUpload || current.UsedEntries != 5 || current.LastAckAt != 0 {
		t.Fatal("backoff invented a result", current)
	}
	q.retryAt = time.Time{}
	_, err = q.cycle(t.Context(), 15, nil, func() uint64 { return 18 }, acceptHost, time.Now().Add(time.Minute))
	if err == nil || q.snapshot().LastUpload != first.LastUpload {
		t.Fatal("identity guard reported a network operation")
	}
}
