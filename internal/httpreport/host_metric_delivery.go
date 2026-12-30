package httpreport

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
	"github.com/tuxbuddy/manage-agent/internal/metrics"
)

// A collector owns the log and calls cycle synchronously. Heartbeats and
// Prometheus never acquire a database connection or wait for an HTTP request.
type hostMetrics struct {
	store     *hostMetricStore
	memory    metricQueue
	stats     heartbeat.MechanismStats
	latest    atomic.Pointer[heartbeat.MechanismStats]
	watermark int
	retryAt   time.Time
	owner     uint64
}

func newHostMetrics(dir, origin, machine string, cfg config.PersistenceConfig) (*hostMetrics, error) {
	lim := cfg.HostMetrics.Normalized()
	q := &hostMetrics{watermark: cfg.WatermarkPercent}
	q.stats = heartbeat.MechanismStats{Mechanism: heartbeat.MechanismHostMetrics, Storage: "memory", LimitEntries: maxPendingSamples}
	var err error
	if !lim.Disabled {
		q.store, err = openHostStore(dir, origin, machine, lim)
		if err != nil {
			q.stats.Degraded = true
		}
	}
	if q.store != nil {
		q.stats.Storage = "disk"
		q.stats.LimitBytes = lim.MaxBytes
		q.stats.LimitEntries = lim.MaxEntries
		q.stats.RetainSec = lim.RetainSec
	}
	q.publish()
	return q, err
}

func (q *hostMetrics) restore(id uint64) error {
	if id == 0 || q.store == nil {
		return nil
	}
	d, err := q.store.depth(id)
	q.stats.UsedEntries, q.stats.UsedBytes, q.stats.OldestAt = d.count, d.bytes, d.oldest
	q.stats.Degraded = err != nil
	if q.owner != id {
		q.stats.LastAckAt = 0
		q.stats.LastUpload = nil
	}
	q.owner = id
	q.publish()
	return err
}

func (q *hostMetrics) close() {
	if q.store != nil {
		_ = q.store.db.Close()
	}
}

func (q *hostMetrics) publish() {
	st := q.stats
	st.ScopeAgentID = q.owner
	// A successful disk append may publish before a leftover memory
	// backlog is rebound. Never expose it in another agent's snapshot.
	pending := q.memory.pending
	if q.memory.owner != q.owner {
		pending = nil
	}
	st.UsedEntries += int64(len(pending))
	st.Watermark = heartbeat.WatermarkHit(st.UsedEntries, st.LimitEntries, q.watermark) ||
		heartbeat.WatermarkHit(st.UsedBytes, st.LimitBytes, q.watermark)
	if len(pending) > 0 {
		if ts := pending[0].TS; st.OldestAt == 0 || ts < st.OldestAt {
			st.OldestAt = ts
		}
	}
	st.DroppedByType = map[string]int64{"samples": st.DroppedTotal}
	st.EvictedByType = map[string]int64{"samples": st.EvictedTotal}
	q.latest.Store(&st)
	metrics.MetricsPushPending.Set(float64(st.UsedEntries))
}

func (q *hostMetrics) snapshot() heartbeat.MechanismStats { return *q.latest.Load() }

func (q *hostMetrics) fallback(ctx context.Context, id uint64, fresh []MetricSample, send metricSend) (int, error) {
	if time.Now().Before(q.retryAt) {
		lost := q.memory.bind(id)
		lost += q.memory.retain(append(q.memory.pending, fresh...))
		q.stats.DroppedTotal += int64(lost)
		return lost, nil
	}
	before := len(q.memory.pending)
	if q.memory.owner != id {
		before = 0
	}
	// Each successful request is final, even if a later packet in this
	// cycle fails. Only rows already queued at entry are replays.
	countReplay := func(ctx context.Context, agent uint64, rows []MetricSample) error {
		if err := send(ctx, agent, rows); err != nil {
			return err
		}
		replayed := min(before, len(rows))
		q.stats.ReplayedTotal += int64(replayed)
		before -= replayed
		return nil
	}
	dropped, err := q.memory.submit(ctx, id, fresh, countReplay)
	// Backpressure applies to the same endpoint across storage transitions.
	q.retryAt = q.memory.retryAt
	q.memory.retryAt = time.Time{}
	q.stats.DroppedTotal += int64(dropped)
	return dropped, err
}

// Buffer the new observation before the first request. New samples are still
// journaled during Retry-After. Only the old process-local queue is used if
// the disk was disabled or cannot be opened. A transient transaction failure
// leaves previous packets untouched and puts fresh observations in memory.
func (q *hostMetrics) cycle(ctx context.Context, id uint64, fresh []MetricSample, current func() uint64,
	send metricSend, nextCollection time.Time) (int, error) {
	if id == 0 {
		return 0, nil
	}
	defer q.publish()
	if q.owner != id {
		// Do not mix a failed disk read with a prior owner's gauge.
		q.stats.UsedEntries, q.stats.UsedBytes, q.stats.OldestAt = 0, 0, 0
		q.owner = id
		q.retryAt = time.Time{}
		q.stats.LastAckAt = 0
		q.stats.LastUpload = nil
	}
	sendPacket := send
	send = func(ctx context.Context, agent uint64, rows []MetricSample) error {
		if current() != agent {
			return errors.New("agent identity changed before metric delivery")
		}
		err := sendPacket(ctx, agent, rows)
		// Allocate once per attempt. Published snapshots may still reference
		// the previous value on the heartbeat goroutine.
		result := &heartbeat.UploadOutcome{At: time.Now().Unix(), Samples: len(rows), Outcome: "unknown"}
		var status *httpStatusError
		switch {
		case err == nil:
			result.Outcome = "acknowledged"
			q.stats.LastAckAt = result.At
		case errors.As(err, &status) && !status.metricRetryAt.IsZero():
			result.Outcome = "refused"
		}
		q.stats.LastUpload = result
		return err
	}
	if q.store == nil {
		return q.fallback(ctx, id, fresh, send)
	}
	now := time.Now()
	out, err := q.store.append(id, now.Unix(), fresh)
	if err != nil {
		q.stats.Degraded = true
		dropped, failed := q.fallback(ctx, id, fresh, send)
		return dropped, errors.Join(err, failed)
	}
	q.stats.UsedEntries = out.count
	q.stats.UsedBytes = out.bytes
	q.stats.OldestAt = out.oldest
	q.stats.DroppedTotal += out.rejected + out.changed
	q.stats.EvictedTotal += out.displaced + out.expired
	q.stats.Degraded = len(q.memory.pending) > 0
	recordHostLoss("capacity", out.rejected+out.displaced)
	recordHostLoss("agent_changed", out.changed)
	recordHostLoss("expired", out.expired)
	lost := int(out.rejected + out.changed + out.displaced + out.expired)
	q.publish()
	if now.Before(q.retryAt) {
		return lost, nil
	}
	if len(q.memory.pending) > 0 {
		n, err := q.fallback(ctx, id, nil, send)
		lost += n
		if err != nil {
			return lost, err
		}
		q.stats.Degraded = false
	}
	pause := time.Second / time.Duration(q.store.limits.ReplayRatePerSec)
	for q.stats.UsedEntries > 0 && time.Until(nextCollection) > time.Second {
		if err := ctx.Err(); err != nil {
			return lost, err
		}
		p, err := q.store.front(id)
		if err != nil {
			q.stats.Degraded = true
			return lost, err
		}
		batch, invalid := p.decode()
		sent := false
		switch {
		case invalid != nil:
			q.stats.Degraded = true
			// Count loss only when the rejected row was actually removed.
		case time.Now().Unix()-p.queued >= q.store.limits.RetainSec:
			// The bound also applies while slowly draining a large backlog.
		default:
			if err = send(ctx, id, batch); err != nil {
				metrics.MetricsPushTotal.WithLabelValues("error").Inc()
				var status *httpStatusError
				if errors.As(err, &status) {
					q.retryAt = status.metricRetryAt
				}
				return lost, err
			}
			metrics.MetricsPushTotal.WithLabelValues("success").Inc()
			sent = true
		}
		oldest, err := q.store.remove(id, p)
		if err != nil {
			q.stats.Degraded = true
			return lost, err
		}
		if !sent {
			lost += int(p.n)
			if invalid != nil {
				q.stats.DroppedTotal += p.n
				recordHostLoss("corrupt", p.n)
			} else {
				q.stats.EvictedTotal += p.n
				recordHostLoss("expired", p.n)
			}
		} else if p.id <= out.previous {
			q.stats.ReplayedTotal += p.n
		}
		q.stats.UsedEntries -= p.n
		q.stats.UsedBytes -= p.size
		q.stats.OldestAt = oldest
		q.publish()
		if q.stats.UsedEntries > 0 && !sleepAfter(ctx, pause) {
			return lost, ctx.Err()
		}
	}
	return lost, nil
}

func recordHostLoss(reason string, count int64) {
	if count > 0 {
		metrics.MetricsPushDropped.WithLabelValues(reason).Add(float64(count))
	}
}
