package httpreport

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

func TestMetricRefusalMustBeUnambiguous(t *testing.T) {
	for _, tc := range []struct {
		name, field, extra string
	}{
		{"two decisions", "X-Manage-Ingest", "unknown"},
		{"repeated decision", "X-Manage-Ingest", "refused"},
		{"two deadlines", "Retry-After", "2"},
		{"two endpoints", "X-Manage-Heartbeat", "refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			h.Set("X-Manage-Ingest", "refused")
			h.Set("Retry-After", "1")
			h.Add(tc.field, tc.extra)
			res := &http.Response{StatusCode: http.StatusServiceUnavailable, Header: h}
			if !metricRetryAt(res, 1007).IsZero() || heartbeatRetryAfter(res, 1007) != 0 {
				t.Fatal("contradictory admission evidence was accepted")
			}
		})
	}
}

func TestMetricConflictingReplyKeepsOriginalPacket(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("X-Manage-Ingest", "refused")
		w.Header().Add("X-Manage-Ingest", "unknown")
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"code":1007,"message":"ambiguous"}`))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL, AgentToken: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{Disabled: true})
	first := queueSamples(0, 4)
	second := queueSamples(4, 3)
	if n, err := hostCycle(t, q, 8, first, client.UploadMetrics); n != 0 || err == nil {
		t.Fatal("expected ambiguous response", n, err)
	}
	if q.memory.uncertain != len(first) || !q.retryAt.IsZero() {
		t.Fatal("prior packet boundary lost after a conflicting 503")
	}
	var packets [][]MetricSample
	_, err = hostCycle(t, q, 8, second, func(_ context.Context, _ uint64, rows []MetricSample) error {
		packets = append(packets, append([]MetricSample(nil), rows...))
		return nil
	})
	if err != nil || !reflect.DeepEqual(packets, [][]MetricSample{first, second}) {
		t.Fatal("retry merged with an unacknowledged packet")
	}
}

func TestMetricCanceledFallbackPreservesSamples(t *testing.T) {
	for _, disk := range []bool{false, true} {
		name := "memory"
		if disk {
			name = "disk temporarily unavailable"
		}
		t.Run(name, func(t *testing.T) {
			q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{Disabled: !disk})
			if disk {
				if _, err := q.store.db.Exec("PRAGMA query_only=ON"); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			fresh := queueSamples(0, 5)
			n, err := q.cycle(ctx, 12, fresh, func() uint64 { return 12 }, func(context.Context, uint64, []MetricSample) error {
				t.Fatal("attempted transport after cancel")
				return nil
			}, time.Now().Add(time.Minute))
			if !errors.Is(err, context.Canceled) || n != 0 || q.snapshot().UsedEntries != 5 || !reflect.DeepEqual(q.memory.pending, fresh) {
				t.Fatalf("unreported fresh samples on cancellation: kept %d, dropped %d, error %v", q.snapshot().UsedEntries, n, err)
			}
			if disk {
				if _, err := q.store.db.Exec("PRAGMA query_only=OFF"); err != nil {
					t.Fatal(err)
				}
			}
			var got []MetricSample
			_, err = hostCycle(t, q, 12, queueSamples(5, 1), func(_ context.Context, _ uint64, items []MetricSample) error {
				got = append(got, items...)
				return nil
			})
			if err != nil || !reflect.DeepEqual(got, queueSamples(0, 6)) || q.snapshot().UsedEntries != 0 || q.snapshot().ReplayedTotal != 5 {
				t.Fatal("misreported queue recovery", err, q.snapshot())
			}
		})
	}
}

func TestMetricFallbackPartialProgress(t *testing.T) {
	q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{Disabled: true})
	q.memory = metricQueue{owner: 7, pending: queueSamples(0, 2100)}
	var sizes []int
	n, err := hostCycle(t, q, 7, queueSamples(2100, 3), func(_ context.Context, _ uint64, items []MetricSample) error {
		sizes = append(sizes, len(items))
		if len(sizes) == 2 {
			return errors.New("second batch disconnected")
		}
		return nil
	})
	s := q.snapshot()
	if n != 0 || err == nil || len(sizes) != 2 || s.LastAckAt == 0 || s.ReplayedTotal != int64(sizes[0]) || s.UsedEntries != 2103-int64(sizes[0]) {
		t.Fatalf("confirmed prefix not counted: sends %v, acknowledged %d, pending %d", sizes, s.ReplayedTotal, s.UsedEntries)
	}
	if _, err := hostCycle(t, q, 7, nil, acceptHost); err != nil || q.snapshot().ReplayedTotal != 2103 || q.snapshot().UsedEntries != 0 {
		t.Fatal("replay count after reconnect", err, q.snapshot())
	}
}
