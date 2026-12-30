package httpreport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

func queueSamples(start, count int) []MetricSample {
	rows := make([]MetricSample, count)
	for i := range rows {
		rows[i] = MetricSample{TS: int64(start + i + 1), Metric: "load1", Value: float64(start + i), Tags: map[string]string{"node": "lab"}}
	}
	return rows
}

func TestMetricQueueFullReconnect(t *testing.T) {
	ctx := t.Context()
	unstable := errors.New("reply lost")
	for _, failAt := range []int{0, 1, 2} {
		t.Run(fmt.Sprint(failAt), func(t *testing.T) {
			q := metricQueue{owner: 5, pending: queueSamples(0, maxPendingSamples)}
			next := queueSamples(maxPendingSamples, 21)
			var sizes []int
			var sent []MetricSample
			send := func(ctx context.Context, id uint64, s []MetricSample) error {
				sizes = append(sizes, len(s))
				if id != 5 || len(s) > maxMetricUpload {
					t.Fatalf("wrong owner or capacity %d/%d", id, len(s))
				}
				if len(sizes) == failAt {
					return unstable
				}
				sent = append(sent, s...)
				return nil
			}
			dropped, err := q.submit(ctx, 5, next, send)
			switch failAt {
			case 0:
				if err != nil || dropped != 0 || len(q.pending) != 0 || len(sizes) != 11 ||
					!reflect.DeepEqual(sent, queueSamples(0, maxPendingSamples+21)) {
					t.Fatalf("lost on reconnect %d %+v %v", dropped, sizes, err)
				}
			case 1:
				if !errors.Is(err, unstable) || dropped != 21 || len(sizes) != 1 || !reflect.DeepEqual(q.pending, append(queueSamples(0, maxMetricUpload), queueSamples(21+maxMetricUpload, maxPendingSamples-maxMetricUpload)...)) {
					t.Fatal("unbounded failure or wrong eviction")
				}
			case 2:
				if !errors.Is(err, unstable) || dropped != 0 || len(sizes) != 2 || !reflect.DeepEqual(q.pending, queueSamples(maxMetricUpload, maxPendingSamples+21-maxMetricUpload)) {
					t.Fatal("acknowledged backlog was retained")
				}
			}
		})
	}
}

func TestMetricQueueKeepsPrefixWithoutCrossingIdentity(t *testing.T) {
	var q metricQueue
	failed := func(context.Context, uint64, []MetricSample) error { return errors.New("no response") }
	for i := 0; i < 3; i++ {
		if n, err := q.submit(t.Context(), 7, queueSamples(i*10, 10), failed); n != 0 || err == nil {
			t.Fatal(n, err)
		}
	}
	if !reflect.DeepEqual(q.pending, queueSamples(0, 30)) {
		t.Fatal("pending order changed")
	}
	if n, err := q.submit(t.Context(), 0, nil, failed); n != 0 || err != nil || len(q.pending) != 30 {
		t.Fatal("temporarily unavailable identity")
	}
	called := false
	n, err := q.submit(t.Context(), 8, queueSamples(30, 8), func(ctx context.Context, id uint64, s []MetricSample) error {
		called = true
		if id != 8 || !reflect.DeepEqual(s, queueSamples(30, 8)) {
			t.Fatal("samples crossed registrations")
		}
		return nil
	})
	if !called || n != 30 || err != nil || len(q.pending) != 0 {
		t.Fatalf("drop=%d err=%v", n, err)
	}
}

func TestMetricQueueHonorsExplicitRetryAfter(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Manage-Ingest", "refused")
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"code":1007,"message":"temporarily busy"}`))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL, AgentToken: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	var q metricQueue
	before := time.Now()
	n, err := q.submit(t.Context(), 5, queueSamples(0, 3), client.UploadMetrics)
	if err == nil || n != 0 || len(q.pending) != 3 || q.retryAt.Before(before.Add(time.Second)) {
		t.Fatalf("missing refusal delay %+v %v", q, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = q.submit(ctx, 5, nil, func(context.Context, uint64, []MetricSample) error { t.Fatal("sent after cancellation"); return nil }); !errors.Is(err, context.Canceled) || len(q.pending) != 3 {
		t.Fatal("lost pending on cancellation")
	}
	due := q.retryAt
	n, err = q.submit(t.Context(), 5, queueSamples(3, 1), func(ctx context.Context, id uint64, s []MetricSample) error {
		if time.Now().Before(due) || !reflect.DeepEqual(s, queueSamples(0, 4)) {
			t.Fatal("early or incomplete retry")
		}
		return nil
	})
	if n != 0 || err != nil || len(q.pending) != 0 || !q.retryAt.IsZero() {
		t.Fatal("pending not acknowledged")
	}
}

func TestMetricQueueRequiresCompleteRefusal(t *testing.T) {
	for _, tc := range []struct {
		status, code    int
		marker, seconds string
	}{
		{500, 1007, "refused", "1"}, {503, 1009, "refused", "1"}, {503, 1007, "", "1"},
		{503, 1007, "refused", "-1"}, {503, 1007, "refused", "999999999999999999999999"},
		{503, 1007, "refused", "0"}, {503, 1007, "refused", "61"}, {503, 1007, "refused", ""},
	} {
		r := &http.Response{StatusCode: tc.status, Header: make(http.Header)}
		r.Header.Set("X-Manage-Ingest", tc.marker)
		r.Header.Set("Retry-After", tc.seconds)
		if !metricRetryAt(r, tc.code).IsZero() {
			t.Fatalf("incomplete marker %+v", tc)
		}
	}
}

// Drop a reply only after "committing" the first batch of a full queue.
// The following attempt must present the exact same request. A suffix of
// it cannot be recognized by the service's full-batch receipt.
func TestMetricQueueLostFullReceipt(t *testing.T) {
	q := metricQueue{owner: 5, pending: queueSamples(0, maxPendingSamples)}
	lost := errors.New("committed but reply lost")
	var first, stored []MetricSample
	dropped, err := q.submit(t.Context(), 5, queueSamples(maxPendingSamples, 21),
		func(_ context.Context, _ uint64, s []MetricSample) error {
			first = append(first, s...)
			stored = append(stored, s...)
			return lost
		})
	if !errors.Is(err, lost) || dropped != 21 || len(q.pending) != maxPendingSamples || len(first) == 0 {
		t.Fatal("first attempt and bounded eviction")
	}
	retry := 0
	dropped, err = q.submit(t.Context(), 5, queueSamples(maxPendingSamples+21, 21), func(_ context.Context, _ uint64, s []MetricSample) error {
		retry++
		if retry == 1 {
			if !reflect.DeepEqual(s, first) {
				t.Fatalf("ambiguous request changed: original=%d@%d retry=%d@%d", len(first), first[0].TS, len(s), s[0].TS)
			}
			return nil
		}
		stored = append(stored, s...)
		return nil
	})
	// Capacity evictions may only affect the oldest samples still unsent,
	// never an unresolved batch or a sample from the latest recovery tick.
	want := append(queueSamples(0, len(first)), queueSamples(len(first)+21, maxPendingSamples+21-len(first))...)
	if err != nil || dropped != 0 || len(q.pending) != 0 || retry < 2 || !reflect.DeepEqual(stored, want) {
		t.Fatalf("dropped=%d err=%v pending=%d stored=%d", dropped, err, len(q.pending), len(stored))
	}
}

func TestMetricQueueRepeatedRefusalDoesNotTrimUnresolvedWrite(t *testing.T) {
	var q metricQueue
	// 01 may have committed. 02 refuses the resend before inspecting it.
	first := queueSamples(0, 21)
	unknown := func(context.Context, uint64, []MetricSample) error { return errors.New("unknown") }
	if n, err := q.submit(t.Context(), 5, first, unknown); n != 0 || err == nil {
		t.Fatal(n, err)
	}
	refuse := func(_ context.Context, _ uint64, s []MetricSample) error {
		if !reflect.DeepEqual(s, first) {
			t.Fatal("unresolved write was split")
		}
		return &httpStatusError{status: 503, metricRetryAt: time.Now().Add(-time.Second)}
	}
	for i := 0; i < 3; i++ {
		n, err := q.submit(t.Context(), 5, queueSamples(21+i*maxPendingSamples, maxPendingSamples), refuse)
		wantDrop := maxPendingSamples
		if i == 0 {
			wantDrop = 21
		}
		if err == nil || n != wantDrop || len(q.pending) != maxPendingSamples ||
			!reflect.DeepEqual(q.pending[:21], first) ||
			!reflect.DeepEqual(q.pending[21:], queueSamples(42+i*maxPendingSamples, maxPendingSamples-21)) {
			t.Fatal("wrong retention or drop accounting", i, n, len(q.pending))
		}
	}
}

func TestMetricQueueExplicitRefusalKeepsNewest(t *testing.T) {
	var q metricQueue
	refused := func(context.Context, uint64, []MetricSample) error {
		return &httpStatusError{status: 503, metricRetryAt: time.Now().Add(-time.Second)}
	}
	n, err := q.submit(t.Context(), 7, queueSamples(0, maxPendingSamples+21), refused)
	if n != 21 || err == nil || q.uncertain != 0 || !reflect.DeepEqual(q.pending, queueSamples(21, maxPendingSamples)) {
		t.Fatal("unexpected eviction for uncommitted receipt")
	}
}

// The request may already be in the database when the connection closes.
// Repeating it once on overflow must either preserve all samples or stop
// at the existing capacity with the unresolved request intact.
func TestMetricQueueOverflowInterruptedReply(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail int
		end  error
	}{
		{"first", 1, io.EOF}, {"repeated", 2, io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := metricQueue{owner: 5, pending: queueSamples(0, maxPendingSamples)}
			started := time.Now()
			var first, received []MetricSample
			calls := 0
			n, err := q.submit(t.Context(), 5, queueSamples(maxPendingSamples, 21), func(_ context.Context, _ uint64, s []MetricSample) error {
				calls++
				if calls == 1 {
					first = append(first, s...)
				}
				if calls == 2 && (!reflect.DeepEqual(first, s) || time.Since(started) < time.Second) {
					t.Fatal("changed or immediate retry")
				}
				if calls <= tc.fail {
					return fmt.Errorf("post: %w", tc.end)
				}
				received = append(received, s...)
				return nil
			})
			if tc.fail == 1 {
				if n != 0 || err != nil || len(q.pending) != 0 || !reflect.DeepEqual(received, queueSamples(0, maxPendingSamples+21)) {
					t.Fatal("avoidable drop on interrupted response")
				}
			} else if calls != 2 || n != 21 || !errors.Is(err, tc.end) || len(q.pending) != maxPendingSamples || !reflect.DeepEqual(first, q.pending[:len(first)]) {
				t.Fatal("unbounded retry or split packet", calls, n, err)
			}
		})
	}
}

func TestMetricQueueInterruptedReplyBelowLimitAndCancel(t *testing.T) {
	q := metricQueue{}
	calls := 0
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	send := func(context.Context, uint64, []MetricSample) error {
		calls++
		if calls == 2 {
			cancel()
		}
		return io.EOF
	}
	if n, err := q.submit(ctx, 2, queueSamples(0, 21), send); n != 0 || !errors.Is(err, io.EOF) || calls != 1 || len(q.pending) != 21 {
		t.Fatal("unexpected extra attempt below capacity")
	}
	if n, err := q.submit(ctx, 2, queueSamples(21, maxPendingSamples), send); n != 21 || !errors.Is(err, io.EOF) || calls != 2 || len(q.pending) != maxPendingSamples {
		t.Fatal("unexpected attempt after cancellation")
	}
}

func TestUploadMetricsRequiresCompleteAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		body string
		ok   bool
	}{
		{"", false}, {`{}`, false}, {`{"code":0,"data":null}`, false}, {`{"code":0,"data":{}}`, false},
		{`{"code":0,"data":{"accepted":1}}`, false}, {`{"code":0,"data":{"accepted":3}}`, false},
		{`{"data":{"accepted":2}}`, false},
		{`{"code":null,"data":{"accepted":2}}`, false},
		{`{"code":0,"data":{"accepted":2,"inserted":null,"deduplicated":null}}`, false},
		{`{"code":0,"data":{"accepted":2,"replay_protected":true}}`, false},
		{`{"code":0,"data":{"accepted":2,"inserted":1}}`, false},
		{`{"code":0,"data":{"accepted":2,"deduplicated":1}}`, false},
		{`{"code":0,"data":{"accepted":2,"inserted":1,"deduplicated":0}}`, false},
		{`{"code":0,"data":{"accepted":2,"inserted":3,"deduplicated":-1}}`, false},
		{`{"code":0,"data":{"accepted":2,"inserted":1,"deduplicated":1}}`, true},
		{`{"code":0,"data":{"accepted":2}}`, true},
		{`{"code":0,"data":{"accepted":2,"inserted":0,"deduplicated":2}}`, true},
		{`{"code":0,"data":{"accepted":2,"inserted":2,"deduplicated":0,"replay_protected":false}}`, true},
		{`{"code":0,"data":{"accepted":2,"inserted":0,"deduplicated":2,"replay_protected":true}}`, true},
		{`{"code":0,"data":{"accepted":2,"future":{"accepted":5}},"meta":["n"]}`, true},
	} {
		t.Run(tc.body, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			c, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL, AgentToken: "fixture"})
			if err != nil {
				t.Fatal(err)
			}
			q := metricQueue{}
			n, err := q.submit(t.Context(), 2, queueSamples(0, 2), c.UploadMetrics)
			if n != 0 || (err == nil) != tc.ok || (len(q.pending) == 0) != tc.ok {
				t.Fatal(err, len(q.pending))
			}
			disk := openHostTest(t, t.TempDir(), config.HostMetricsConfig{})
			n, err = hostCycle(t, disk, 2, queueSamples(0, 2), c.UploadMetrics)
			depth, e := disk.store.depth(2)
			if e != nil || n != 0 || (err == nil) != tc.ok || depth.count != disk.snapshot().UsedEntries ||
				(tc.ok && depth.count != 0) || (!tc.ok && depth.count != 2) {
				t.Fatal(err, e, depth, disk.snapshot())
			}
		})
	}
}
