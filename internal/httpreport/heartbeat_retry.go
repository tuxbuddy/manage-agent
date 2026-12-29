package httpreport

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/oekit/pkg/timex"
)

// A 503 alone is ambiguous. Only the heartbeat admission gate can say that
// dispatch never happened. Neither an upload receipt nor a proxy error counts.
func heartbeatRetryAfter(resp *http.Response, code int) time.Duration {
	if resp.StatusCode != http.StatusServiceUnavailable || code != 1007 {
		return 0
	}
	marker := resp.Header.Values("X-Manage-Heartbeat")
	wait := resp.Header.Values("Retry-After")
	if len(marker) != 1 || marker[0] != "refused" || len(wait) != 1 {
		return 0
	}
	seconds, err := strconv.ParseUint(wait[0], 10, 8)
	if err != nil || seconds == 0 || seconds > 5 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

// sendHeartbeat allows one fresh observation between scheduled ticks. Leave
// time for the normal cadence even if the extra request stalls. Rebuild the
// body from current counters and never replay an old snapshot or identity.
func sendHeartbeat(ctx context.Context, next time.Time, current func() uint64, send func(context.Context, uint64) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	id := current()
	until := time.Now().Add(requestTimeout)
	if next.Before(until) {
		until = next
	}
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	err := send(ctx, id)
	var busy *httpStatusError
	if !errors.As(err, &busy) || busy.heartbeatRetry <= 0 {
		return err
	}
	wait := timex.AddJitter(busy.heartbeatRetry, int64(500*time.Millisecond))
	// Preserve a one-second margin before the next poll and leave at least
	// one second to finish the additional request.
	cutoff := until.Add(-time.Second)
	if time.Until(cutoff) < wait+time.Second {
		return err
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if current() != id || time.Until(cutoff) < time.Second {
		return err
	}
	retry, cancel := context.WithDeadline(ctx, cutoff)
	defer cancel()
	return send(retry, id)
}
