package httpreport

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/metrics"
)

// Keep an uncertain write small enough to retain it intact even during
// a prolonged outage. The rest of the queue remains available for new data.
const maxMetricUpload = 1000

// metricQueue is owned by a single collector loop. Preserve the original
// order and timestamps so a server can recognize a committed prefix after a
// lost response. Never attribute a failed batch to a new registration.
type metricQueue struct {
	owner     uint64
	pending   []MetricSample
	uncertain int // leading samples last sent without a definitive reply
	retryAt   time.Time
}

// The control plane uses this exact combination only when no data was
// committed. Do not treat other 503s or response timeouts as an explicit
// refusal. Waiting is bounded and never blocks heartbeat or plugin traffic.
func metricRetryAt(resp *http.Response, code int) time.Time {
	delay := admissionDelay(resp, code, "X-Manage-Ingest", 60)
	if delay == 0 {
		return time.Time{}
	}
	return time.Now().Add(delay)
}

func (q *metricQueue) wait(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	d := time.Until(q.retryAt)
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

type metricSend func(context.Context, uint64, []MetricSample) error

func (q *metricQueue) bind(id uint64) (dropped int) {
	if q.owner != id {
		dropped = len(q.pending)
		if dropped > 0 {
			metrics.MetricsPushDropped.WithLabelValues("agent_changed").Add(float64(dropped))
		}
		*q = metricQueue{owner: id}
	}

	return dropped
}

// Retain pending and fresh observations during an outage or Retry-After.
// Keep the complete uncertain packet before evicting any unsent samples.
func (q *metricQueue) retain(all []MetricSample) int {
	excess := max(0, len(all)-maxPendingSamples)
	if excess > 0 {
		metrics.MetricsPushDropped.WithLabelValues("capacity").Add(float64(excess))
		all = append(all[:q.uncertain], all[q.uncertain+excess:]...)
	}
	q.pending = append([]MetricSample(nil), all...)
	return excess
}

func (q *metricQueue) submit(ctx context.Context, id uint64, fresh []MetricSample, send metricSend) (dropped int, err error) {
	if id == 0 {
		return 0, nil
	}
	dropped = q.bind(id)
	defer func() { metrics.MetricsPushPending.Set(float64(len(q.pending))) }()
	if err = q.wait(ctx); err != nil {
		// No packet was sent. Keep this observation behind any uncertain
		// prefix and account for capacity evictions even during shutdown.
		if len(fresh) > 0 {
			dropped += q.retain(append(q.pending, fresh...))
		}
		return dropped, err
	}
	q.retryAt = time.Time{}
	// Give the entire retained backlog a chance to drain before evicting
	// anything. A failed packet always blocks later packets.
	retried := false
	all := append(q.pending, fresh...)
	for len(all) > 0 {
		if err = ctx.Err(); err != nil {
			dropped += q.retain(all)
			return dropped, err
		}
		n := len(all)
		switch {
		case q.uncertain > 0:
			// A partial retry of a previously committed packet could be
			// mistaken for new data. Reproduce that request verbatim.
			n = q.uncertain
		case n > maxMetricUpload:
			// Avoid leaving a tiny last packet without a host snapshot.
			n = min(maxMetricUpload, n/2)
		}
		if err = send(ctx, id, all[:n]); err != nil {
			metrics.MetricsPushTotal.WithLabelValues("error").Inc()
			var status *httpStatusError
			if errors.As(err, &status) {
				q.retryAt = status.metricRetryAt
			}
			// An explicit refusal of a retry does not settle the original
			// attempt. Protect that packet until it is acknowledged.
			if q.retryAt.IsZero() {
				q.uncertain = n
			}
			if excess := len(all) - maxPendingSamples; excess > 0 {
				// Only when we would otherwise have to discard samples and
				// the response ended early, make one bounded, jittered
				// attempt to settle exactly this packet before eviction.
				// No extra attempt on backpressure, authorization, or other
				// status errors. Never busy-loop on a persistent outage.
				if !retried && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) &&
					sleepAfter(ctx, jitterInterval(2*time.Second)) {
					retried = true
					continue
				}
			}
			dropped += q.retain(all)
			return dropped, err
		}
		metrics.MetricsPushTotal.WithLabelValues("success").Inc()
		q.pending = nil
		q.uncertain = 0
		all = all[n:]
	}
	return dropped, nil
}
