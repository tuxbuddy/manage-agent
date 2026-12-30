package httpreport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
)

const hostServer = "https://metrics.example.test"

func openHostTest(t *testing.T, base string, lim config.HostMetricsConfig) *hostMetrics {
	t.Helper()
	lim.ReplayRatePerSec = 20
	q, err := newHostMetrics(base, hostServer, "unit-machine", config.PersistenceConfig{HostMetrics: lim})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(q.close)
	return q
}
func hostCycle(t *testing.T, q *hostMetrics, id uint64, data []MetricSample, send metricSend) (int, error) {
	t.Helper()
	return q.cycle(t.Context(), id, data, func() uint64 { return id }, send, time.Now().Add(10*time.Second))
}
func noReply(context.Context, uint64, []MetricSample) error    { return io.ErrUnexpectedEOF }
func acceptHost(context.Context, uint64, []MetricSample) error { return nil }

func TestHostMetricRestartReceipts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "qa ?#")
	q := openHostTest(t, dir, config.HostMetricsConfig{})
	before, after := queueSamples(0, 21), queueSamples(21, 19)
	var observed []MetricSample
	_, err := hostCycle(t, q, 8, before, func(_ context.Context, _ uint64, data []MetricSample) error {
		pending := q.snapshot()
		if pending.Storage != "disk" || pending.UsedEntries != 21 || pending.Degraded || pending.LastAckAt != 0 || pending.OldestAt <= 0 {
			t.Fatalf("not journaled before send: %+v", pending)
		}
		observed = data
		return io.ErrUnexpectedEOF
	})
	if !errors.Is(err, io.ErrUnexpectedEOF) || !reflect.DeepEqual(observed, before) {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "host-metrics", "queue.sqlite")
	f, e := os.Stat(p)
	if e != nil || f.Mode().Perm() != 0o600 {
		t.Fatal("queue file permissions", e)
	}
	q.close()
	raw, e := os.ReadFile(p)
	if e != nil || bytes.Contains(raw, []byte("unit-machine")) || bytes.Contains(raw, []byte(hostServer)) {
		t.Fatal("scope leaked", e)
	}
	restart := openHostTest(t, dir, config.HostMetricsConfig{})
	if err := restart.restore(9); err != nil || restart.snapshot().UsedEntries != 0 {
		t.Fatal("startup identity", err, restart.snapshot())
	}
	if err := restart.restore(8); err != nil || restart.snapshot().UsedEntries != 21 || restart.snapshot().UsedBytes <= 0 || restart.snapshot().OldestAt <= 0 {
		t.Fatal("startup queue", err, restart.snapshot())
	}
	var sent [][]MetricSample
	lost, err := hostCycle(t, restart, 8, after, func(_ context.Context, id uint64, rows []MetricSample) error {
		if id != 8 {
			t.Fatal(id)
		}
		sent = append(sent, rows)
		return nil
	})
	if err != nil || lost != 0 || !reflect.DeepEqual(sent, [][]MetricSample{before, after}) {
		t.Fatal("packet changed on replay", err, lost)
	}
	status := restart.snapshot()
	if status.UsedEntries != 0 || status.UsedBytes != 0 || status.OldestAt != 0 || status.ReplayedTotal != 21 || status.LastAckAt <= 0 || status.DroppedTotal+status.EvictedTotal != 0 {
		t.Fatalf("receipt counters: %+v", status)
	}
	restart.close()
	fresh := openHostTest(t, dir, config.HostMetricsConfig{})
	if _, err = hostCycle(t, fresh, 8, nil, func(context.Context, uint64, []MetricSample) error { t.Fatal("settled row replayed"); return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestHostMetricBurstRetainsTwoMissingReceipts(t *testing.T) {
	q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{})
	prefix := queueSamples(0, 10000)
	for n, batch := range [][]MetricSample{prefix, queueSamples(10000, 21)} {
		lost, err := hostCycle(t, q, 19, batch, func(_ context.Context, _ uint64, s []MetricSample) error {
			if !reflect.DeepEqual(s, prefix[:1000]) {
				t.Fatal("uncertain prefix changed", n)
			}
			return io.ErrUnexpectedEOF
		})
		if lost != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal(lost, err)
		}
	}
	var all []MetricSample
	n, err := hostCycle(t, q, 19, queueSamples(10021, 21), func(_ context.Context, _ uint64, s []MetricSample) error {
		if len(s) > 1000 {
			t.Fatal("wire limit")
		}
		all = append(all, s...)
		return nil
	})
	if err != nil || n != 0 || !reflect.DeepEqual(all, queueSamples(0, 10042)) || q.snapshot().ReplayedTotal != 10021 {
		t.Fatal(len(all), n, err, q.snapshot())
	}
}

func TestHostMetricScopeAndAge(t *testing.T) {
	for _, reason := range []string{"agent", "node", "control", "age"} {
		t.Run(reason, func(t *testing.T) {
			dir := t.TempDir()
			q := openHostTest(t, dir, config.HostMetricsConfig{})
			_, err := hostCycle(t, q, 91, queueSamples(0, 7), noReply)
			if err == nil {
				t.Fatal("outage")
			}
			q.close()
			restored := openHostTest(t, dir, config.HostMetricsConfig{})
			var agent uint64 = 91
			switch reason {
			case "agent":
				agent++
			case "control":
				restored.store.origin = "https://other.example.test"
			case "node":
				restored.store.machine = "other"
			case "age":
				if _, err = restored.store.db.Exec("UPDATE packets SET queued=queued-86401"); err != nil {
					t.Fatal(err)
				}
			}
			var received []MetricSample
			fresh := queueSamples(7, 4)
			n, err := hostCycle(t, restored, agent, fresh, func(_ context.Context, id uint64, s []MetricSample) error {
				if id != agent {
					t.Fatal("changed owner")
				}
				received = append(received, s...)
				return nil
			})
			st := restored.snapshot()
			if n != 7 || err != nil || !reflect.DeepEqual(received, fresh) || st.DroppedTotal+st.EvictedTotal != 7 ||
				(st.EvictedTotal == 7) != (reason == "age") {
				t.Fatal(received, err, st)
			}
		})
	}
}

func TestHostMetricBoundedEviction(t *testing.T) {
	first := queueSamples(0, 4)
	next := queueSamples(4, 4)
	newest := queueSamples(8, 4)
	raw, _ := json.Marshal(first)
	for _, limit := range []config.HostMetricsConfig{{MaxEntries: 8}, {MaxBytes: int64(2*len(raw) + 10)}} {
		q := openHostTest(t, t.TempDir(), limit)
		_, _ = hostCycle(t, q, 1, first, noReply)
		_, _ = hostCycle(t, q, 1, next, noReply)
		if !q.snapshot().Watermark {
			t.Fatal(q.snapshot())
		}
		n, _ := hostCycle(t, q, 1, newest, noReply)
		st := q.snapshot()
		if n != 4 || st.EvictedTotal != 4 || st.UsedEntries != 8 || st.UsedBytes > st.LimitBytes || st.DroppedTotal != 0 {
			t.Fatal(n, st)
		}
		var got [][]MetricSample
		if _, err := hostCycle(t, q, 1, nil, func(_ context.Context, _ uint64, s []MetricSample) error {
			got = append(got, s)
			return nil
		}); err != nil || !reflect.DeepEqual(got, [][]MetricSample{first, newest}) {
			t.Fatal(got, err)
		}
	}
	q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{MaxEntries: 4})
	_, _ = hostCycle(t, q, 1, first, noReply)
	n, _ := hostCycle(t, q, 1, next, noReply)
	if n != 4 || q.snapshot().DroppedTotal != 4 || q.snapshot().UsedEntries != 4 {
		t.Fatal(q.snapshot())
	}
	if n, _ = hostCycle(t, q, 1, queueSamples(4, 5), noReply); n != 5 || q.snapshot().DroppedTotal != 9 {
		t.Fatal(q.snapshot())
	}
	p, err := q.store.front(1)
	if err != nil || !bytes.Equal(p.raw, raw) {
		t.Fatal("oldest ambiguous packet lost", err)
	}
}

func TestHostMetricsModeAndFailures(t *testing.T) {
	for _, choice := range []string{"intentional", "unsafe_dir", "symlink", "busy", "invalid_db"} {
		t.Run(choice, func(t *testing.T) {
			dir := t.TempDir()
			name := filepath.Join(dir, "host-metrics")
			if choice != "intentional" {
				if err := os.Mkdir(name, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			switch choice {
			case "unsafe_dir":
				if err := os.Chmod(name, 0o755); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(filepath.Join(t.TempDir(), "absent"), filepath.Join(name, "queue.sqlite")); err != nil {
					t.Fatal(err)
				}
			case "invalid_db":
				if err := os.WriteFile(filepath.Join(name, "queue.sqlite"), []byte("bad"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := config.PersistenceConfig{}
			cfg.HostMetrics.Disabled = choice == "intentional"
			q, err := newHostMetrics(dir, hostServer, "host", cfg)
			t.Cleanup(q.close)
			if choice == "busy" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err = q.store.db.Exec("PRAGMA query_only=ON"); err != nil {
					t.Fatal(err)
				}
			} else if (err == nil) != cfg.HostMetrics.Disabled || q.snapshot().Storage != "memory" {
				t.Fatal(choice, err, q.snapshot())
			}
			if _, err = hostCycle(t, q, 1, queueSamples(0, 3), noReply); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatal(err)
			}
			st := q.snapshot()
			if st.UsedEntries != 3 || st.Degraded == cfg.HostMetrics.Disabled {
				t.Fatalf("status %+v", st)
			}
			if choice == "busy" {
				if _, err = q.store.db.Exec("PRAGMA query_only=OFF"); err != nil {
					t.Fatal(err)
				}
			}
			var ack []MetricSample
			_, err = hostCycle(t, q, 1, queueSamples(3, 2), func(_ context.Context, _ uint64, items []MetricSample) error { ack = append(ack, items...); return nil })
			if err != nil || !reflect.DeepEqual(ack, queueSamples(0, 5)) || q.snapshot().UsedEntries != 0 {
				t.Fatal(ack, err, q.snapshot())
			}
			if choice == "busy" && q.snapshot().Degraded {
				t.Fatal("recovered store marked degraded")
			}
		})
	}
}

func TestHostMetricsHonorsBackoffWithoutLosingFreshSamples(t *testing.T) {
	q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{})
	later := time.Now().Add(time.Minute)
	refuse := &httpStatusError{status: 503, metricRetryAt: later, err: errors.New("test refusal")}
	if _, err := hostCycle(t, q, 8, queueSamples(0, 4), func(context.Context, uint64, []MetricSample) error { return refuse }); !errors.Is(err, refuse) {
		t.Fatal(err)
	}
	if _, err := hostCycle(t, q, 8, queueSamples(4, 2), func(context.Context, uint64, []MetricSample) error { t.Fatal("retried too soon"); return nil }); err != nil {
		t.Fatal(err)
	}
	if q.snapshot().UsedEntries != 6 {
		t.Fatal(q.snapshot())
	}
	q.retryAt = time.Time{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := q.cycle(ctx, 8, queueSamples(6, 1), func() uint64 { return 8 }, acceptHost, later); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if q.snapshot().UsedEntries != 7 {
		t.Fatal("cancellation lost a packet")
	}
	_, err := q.cycle(t.Context(), 8, nil, func() uint64 { return 9 }, func(context.Context, uint64, []MetricSample) error { t.Fatal("wrong identity"); return nil }, later)
	if err == nil || q.snapshot().UsedEntries != 7 {
		t.Fatal(err, q.snapshot())
	}
	if n, e := hostCycle(t, q, 9, queueSamples(7, 2), acceptHost); n != 7 || e != nil || q.snapshot().UsedEntries != 0 {
		t.Fatal(n, e, q.snapshot())
	}
}

func TestHostMetricCorruptionAndReceiptFailure(t *testing.T) {
	q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{})
	_, _ = hostCycle(t, q, 5, queueSamples(0, 4), noReply)
	if _, err := q.store.db.Exec("UPDATE packets SET payload=x'00'"); err != nil {
		t.Fatal(err)
	}
	n, err := hostCycle(t, q, 5, queueSamples(4, 2), func(_ context.Context, _ uint64, batch []MetricSample) error {
		if !reflect.DeepEqual(batch, queueSamples(4, 2)) {
			t.Fatal("invalid values uploaded")
		}
		return nil
	})
	if n != 4 || err != nil || !q.snapshot().Degraded || q.snapshot().ReplayedTotal != 0 || q.snapshot().DroppedTotal != 4 {
		t.Fatal(n, err, q.snapshot())
	}
	first := queueSamples(6, 7)
	_, err = hostCycle(t, q, 5, first, func(context.Context, uint64, []MetricSample) error {
		_, e := q.store.db.Exec("PRAGMA query_only=ON")
		if e != nil {
			t.Fatal(e)
		}
		return nil
	})
	if err == nil || q.snapshot().UsedEntries != 7 || !q.snapshot().Degraded {
		t.Fatal(err, q.snapshot())
	}
	if _, err = q.store.db.Exec("PRAGMA query_only=OFF"); err != nil {
		t.Fatal(err)
	}
	var sent int
	_, err = hostCycle(t, q, 5, nil, func(_ context.Context, _ uint64, batch []MetricSample) error {
		if !reflect.DeepEqual(first, batch) {
			t.Fatal("lost original after failed removal")
		}
		sent++
		return nil
	})
	if sent != 1 || err != nil || q.snapshot().UsedEntries != 0 || q.snapshot().ReplayedTotal != 7 {
		t.Fatal(sent, err, q.snapshot())
	}
}

func TestHostMetricHeartbeatDuringOutage(t *testing.T) {
	q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{MaxEntries: 25})
	heartbeat.RegisterStats(heartbeat.MechanismHostMetrics, q.snapshot)
	t.Cleanup(func() { heartbeat.UnregisterStats(heartbeat.MechanismHostMetrics) })
	entered, done := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = hostCycle(t, q, 5, queueSamples(0, 21), func(context.Context, uint64, []MetricSample) error { close(entered); <-done; return io.EOF })
	}()
	defer func() { close(done); wg.Wait() }()
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		t.Fatal("did not begin upload")
	}
	raw, e := json.Marshal(heartbeat.Fields()["persistence_stats"])
	if e != nil || !strings.Contains(string(raw), `"mechanism":"host_metrics"`) ||
		!strings.Contains(string(raw), `"used_entries":21`) || !q.snapshot().Watermark || bytes.Contains(raw, []byte("load1")) {
		t.Fatal(string(raw), e)
	}
}

func TestHostMetricNeverEvictIfFreshCannotFit(t *testing.T) {
	q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{MaxEntries: 10})
	_, _ = hostCycle(t, q, 5, queueSamples(0, 7), noReply)
	_, _ = hostCycle(t, q, 5, queueSamples(7, 2), noReply)
	n, _ := hostCycle(t, q, 5, queueSamples(9, 4), noReply)
	s := q.snapshot()
	if n != 4 || s.DroppedTotal != 4 || s.EvictedTotal != 0 || s.UsedEntries != 9 {
		t.Fatalf("evicted a batch without freeing usable space: %d %+v", n, s)
	}
	q.store.limits.MaxEntries = 4
	n, _ = hostCycle(t, q, 5, queueSamples(13, 2), noReply)
	if n != 4 || q.snapshot().UsedEntries != 7 || q.snapshot().EvictedTotal != 2 {
		t.Fatalf("shrinking must retain only the unsettled head: %d %+v", n, q.snapshot())
	}
	var got []MetricSample
	_, err := hostCycle(t, q, 5, nil, func(_ context.Context, _ uint64, rows []MetricSample) error { got = append(got, rows...); return nil })
	if err != nil || !reflect.DeepEqual(got, queueSamples(0, 7)) {
		t.Fatal(got, err)
	}
}

func TestHostMetricBackpressureDuringDiskFailure(t *testing.T) {
	q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{})
	later := time.Now().Add(45 * time.Second)
	refuse := &httpStatusError{status: 503, metricRetryAt: later, err: errors.New("unavailable")}
	_, _ = hostCycle(t, q, 4, queueSamples(0, 5), func(context.Context, uint64, []MetricSample) error { return refuse })
	if _, err := q.store.db.Exec("PRAGMA query_only=ON"); err != nil {
		t.Fatal(err)
	}
	sent := 0
	send := func(_ context.Context, _ uint64, b []MetricSample) error { sent += len(b); return nil }
	_, _ = hostCycle(t, q, 4, queueSamples(5, 2), send)
	if st := q.snapshot(); sent != 0 || !st.Degraded || st.UsedEntries != 7 {
		t.Fatalf("retry during backpressure %d %+v", sent, st)
	}
	if _, err := q.store.db.Exec("PRAGMA query_only=OFF"); err != nil {
		t.Fatal(err)
	}
	_, _ = hostCycle(t, q, 4, queueSamples(7, 3), send)
	if sent != 0 || q.snapshot().UsedEntries != 10 {
		t.Fatal(sent, q.snapshot())
	}
	q.retryAt = time.Time{}
	_, err := hostCycle(t, q, 4, nil, send)
	if err != nil || sent != 10 || q.snapshot().UsedEntries != 0 || q.snapshot().Degraded {
		t.Fatal(sent, err, q.snapshot())
	}
}

func TestHostMetricFallbackHonorsIdentity(t *testing.T) {
	q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{Disabled: true})
	_, _ = hostCycle(t, q, 2, queueSamples(0, 2), noReply)
	n, err := q.cycle(t.Context(), 2, queueSamples(2, 3), func() uint64 { return 3 }, func(context.Context, uint64, []MetricSample) error { t.Fatal("old agent id on wire"); return nil }, time.Now().Add(time.Minute))
	if n != 0 || err == nil || q.snapshot().UsedEntries != 5 {
		t.Fatal(n, err, q.snapshot())
	}
	n, err = hostCycle(t, q, 3, queueSamples(5, 1), acceptHost)
	if n != 5 || err != nil || q.snapshot().DroppedTotal != 5 || q.snapshot().UsedEntries != 0 {
		t.Fatal(n, err, q.snapshot())
	}
}
