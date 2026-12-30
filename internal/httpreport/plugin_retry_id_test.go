package httpreport

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

func TestPluginMetricRetryUsesOneUploadID(t *testing.T) {
	const payload = "stable packet"
	var mu sync.Mutex
	var ids []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != payload || r.URL.Path != "/api/v1/agents/7/plugin-data" {
			t.Error("altered request")
		}
		mu.Lock()
		defer mu.Unlock()
		ids = append(ids, r.Header.Get("X-Manage-Plugin-Upload"))
		if len(ids) == 1 {
			// Lose the first receipt after the sender has transmitted the batch.
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = io.WriteString(w, `{"code":0,"data":{"ok":true,"rows":0}}`)
	}))
	defer srv.Close()
	cli, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	r := PluginReporter{agentID: func() uint64 { return 7 }, client: cli, uploadAttempts: 2, uploadDeadline: 10 * time.Second}
	for _, tier := range []telemetryTier{tierMetrics, tierMetrics, tierEvents, tierArtifacts} {
		if !r.uploadOne(context.Background(), tier, pendingReport{data: []byte(payload), recipient: 7}) {
			t.Fatalf("%s not delivered", tier)
		}
	}
	if err := cli.UploadPluginData(context.Background(), 7, []byte(payload)); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	valid := regexp.MustCompile("^[0-9a-f]{32}$")
	if len(ids) != 6 || !valid.MatchString(ids[0]) || ids[0] != ids[1] || !valid.MatchString(ids[2]) || ids[0] == ids[2] || ids[3] != "" || ids[4] != "" || ids[5] != "" {
		t.Fatalf("wrong upload identities %q", ids)
	}
}

func TestPluginMetricRetryCannotMoveToAnotherAgent(t *testing.T) {
	var mu sync.Mutex
	id := uint64(7)
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		id = 8
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	cli, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	r := PluginReporter{client: cli, agentID: func() uint64 { mu.Lock(); defer mu.Unlock(); return id }, uploadAttempts: 2, uploadDeadline: 10 * time.Second}
	if r.uploadOne(context.Background(), tierMetrics, pendingReport{data: []byte("packet"), recipient: 7}) {
		t.Fatal("invalid ACK")
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("packet moved to a different agent, calls=%d", calls)
	}
}

func TestPluginMetricPendingIsBoundToOriginalAgent(t *testing.T) {
	for _, via := range []string{"report", "explicit"} {
		t.Run(via, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				_, _ = io.WriteString(w, `{"code":0,"data":{"ok":true,"rows":1}}`)
			}))
			defer srv.Close()
			cli, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			id := uint64(7)
			r := PluginReporter{client: cli, agentID: func() uint64 { return id }, metricQ: make(chan pendingReport, 1), uploadAttempts: 1, uploadDeadline: 5 * time.Second}
			if via == "report" {
				err = r.Report([]byte("metric"), 96)
			} else {
				err = r.ReportAsTier([]byte("metric"), 96, tierMetrics)
			}
			if err != nil || len(r.metricQ) != 1 {
				t.Fatal("enqueue", err)
			}
			id = 8
			if r.uploadOne(context.Background(), tierMetrics, <-r.metricQ) || calls.Load() != 0 {
				t.Fatal("queued upload moved after registration changed")
			}
		})
	}
}

func TestPluginMetricConflictDoesNotRetryDifferentContent(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"code":1005,"message":"plugin upload ID does not match the original upload"}`)
	}))
	defer srv.Close()
	cli, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	r := PluginReporter{client: cli, agentID: func() uint64 { return 7 }, uploadAttempts: 2, uploadDeadline: 5 * time.Second}
	if r.uploadOne(context.Background(), tierMetrics, pendingReport{data: []byte("packet"), recipient: 7}) || calls.Load() != 1 {
		t.Fatalf("conflicting marked packet attempted %d times", calls.Load())
	}
}
