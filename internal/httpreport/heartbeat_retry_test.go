package httpreport

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestHeartbeatAdmissionReceipt(t *testing.T) {
	for _, tc := range []struct {
		name          string
		status, code  int
		marker, after []string
		want          time.Duration
	}{
		{"gate", 503, 1007, []string{"refused"}, []string{"1"}, time.Second},
		{"upper bound", 503, 1007, []string{"refused"}, []string{"5"}, 5 * time.Second},
		{"old service", 503, 1007, nil, []string{"1"}, 0},
		{"ordinary gateway", 503, 0, nil, []string{"1"}, 0},
		{"unrelated", 503, 1007, []string{"other"}, []string{"1"}, 0},
		{"multiple markers", 503, 1007, []string{"refused", "other"}, []string{"1"}, 0},
		{"multiple waits", 503, 1007, []string{"refused"}, []string{"1", "3"}, 0},
		{"unknown outcome", 503, 0, []string{"refused"}, []string{"1"}, 0},
		{"authentication", 401, 1007, []string{"refused"}, []string{"1"}, 0},
		{"unavailable", 502, 1007, []string{"refused"}, []string{"1"}, 0},
		{"rate limit", 429, 1007, []string{"refused"}, []string{"1"}, 0},
		{"no wait", 503, 1007, []string{"refused"}, nil, 0},
		{"zero", 503, 1007, []string{"refused"}, []string{"0"}, 0},
		{"over budget", 503, 1007, []string{"refused"}, []string{"6"}, 0},
		{"invalid", 503, 1007, []string{"refused"}, []string{"2.0"}, 0},
		{"negative", 503, 1007, []string{"refused"}, []string{"-5"}, 0},
		{"overflow", 503, 1007, []string{"refused"}, []string{"4294967297"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &http.Response{StatusCode: tc.status, Header: make(http.Header)}
			r.Header["X-Manage-Heartbeat"] = tc.marker
			r.Header["Retry-After"] = tc.after
			if tc.marker == nil {
				r.Header.Set("X-Manage-Ingest", "refused")
			}
			if got := heartbeatRetryAfter(r, tc.code); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHeartbeatRecoveryLimits(t *testing.T) {
	for _, name := range []string{
		"healthy", "ordinary failure", "already stopped", "stop during wait", "identity changed",
		"tick imminent", "slow first call", "parent deadline", "second refusal", "second rejected token",
		"retry held", "accepted",
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var id atomic.Uint64
				id.Store(7)
				now := time.Now()
				next := now.Add(20 * time.Second)
				refusal := &httpStatusError{heartbeatRetry: time.Second, status: 503, err: errors.New("busy")}
				auth := &httpStatusError{status: 401, err: errors.New("denied")}
				other := errors.New("upstream error")
				want := error(refusal)
				requests := 1
				switch name {
				case "healthy":
					want = nil
				case "ordinary failure":
					want = other
				case "already stopped":
					cancel()
					want = context.Canceled
					requests = 0
				case "stop during wait":
					time.AfterFunc(100*time.Millisecond, cancel)
					want = context.Canceled
				case "identity changed":
					time.AfterFunc(100*time.Millisecond, func() { id.Store(8) })
				case "tick imminent":
					next = now.Add(2 * time.Second)
				case "parent deadline":
					limited, stop := context.WithTimeout(ctx, 2*time.Second)
					defer stop()
					ctx = limited
				case "slow first call":
					next = now.Add(time.Minute)
				case "second refusal":
					requests = 2
				case "second rejected token":
					requests = 2
					want = auth
				case "retry held":
					requests = 2
					want = context.DeadlineExceeded
				case "accepted":
					requests = 2
					want = nil
				}
				count := 0
				err := sendHeartbeat(ctx, next, id.Load, func(call context.Context, agent uint64) error {
					if agent != 7 {
						t.Fatal("followed a changed identity")
					}
					count++
					if count == 1 {
						switch name {
						case "healthy":
							return nil
						case "ordinary failure":
							return other
						case "slow first call":
							time.Sleep(29 * time.Second)
						}
						return refusal
					}
					if count != 2 {
						t.Fatal("more than one recovery request")
					}
					age := time.Since(now)
					if age < time.Second || age >= 1500*time.Millisecond {
						t.Fatalf("wait %v", age)
					}
					switch name {
					case "second refusal":
						return refusal
					case "second rejected token":
						return auth
					case "retry held":
						<-call.Done()
						return call.Err()
					}
					return nil
				})
				if !errors.Is(err, want) || count != requests {
					t.Fatalf("got %v after %d calls, want %v after %d", err, count, want, requests)
				}
				if name == "retry held" && !time.Now().Before(next) {
					t.Fatal("retry delayed the following scheduled heartbeat")
				}
				if name == "stop during wait" && time.Since(now) > 150*time.Millisecond {
					t.Fatal("cancellation delayed")
				}
			})
		})
	}
}
