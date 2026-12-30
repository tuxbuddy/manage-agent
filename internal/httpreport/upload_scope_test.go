package httpreport

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
)

// The heartbeat may observe a new registration before the collector's
// next tick. It must not claim that the previous owner's queue is its own.
func TestHeartbeatBetweenRegistrationAndNextCollection(t *testing.T) {
	q := openHostTest(t, t.TempDir(), config.HostMetricsConfig{Disabled: true})
	if _, err := hostCycle(t, q, 7, queueSamples(0, 4), noReply); err == nil {
		t.Fatal("missing outage")
	}
	heartbeat.RegisterStats(heartbeat.MechanismHostMetrics, q.snapshot)
	heartbeat.RegisterStats("test_other", func() heartbeat.MechanismStats { return heartbeat.MechanismStats{UsedEntries: 8} })
	defer heartbeat.UnregisterStats(heartbeat.MechanismHostMetrics)
	defer heartbeat.UnregisterStats("test_other")
	received := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		received <- data
		_, _ = io.WriteString(w, `{"code":0}`)
	}))
	defer srv.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: srv.URL, AgentToken: "private"})
	if err != nil {
		t.Fatal(err)
	}
	expect := func(id uint64, want int64) {
		t.Helper()
		if err := client.Heartbeat(t.Context(), id, "test"); err != nil {
			t.Fatal(err)
		}
		data := <-received
		var envelope struct {
			Stats []heartbeat.MechanismStats `json:"persistence_stats"`
		}
		if json.Unmarshal(data, &envelope) != nil || bytes.Contains(data, []byte("ScopeAgentID")) || bytes.Contains(data, []byte("scope_agent_id")) {
			t.Fatal("unexpected encoding")
		}
		got := int64(-1)
		other := false
		for _, st := range envelope.Stats {
			switch st.Mechanism {
			case heartbeat.MechanismHostMetrics:
				got = st.UsedEntries
			case "test_other":
				other = st.UsedEntries == 8
			}
		}
		if got != want || !other {
			t.Fatal("wrong heartbeat snapshot", id, got, want, other)
		}
	}
	expect(7, 4)
	expect(8, -1)
	if n, err := hostCycle(t, q, 8, queueSamples(4, 1), acceptHost); n != 4 || err != nil {
		t.Fatal("did not discard old owner", n, err)
	}
	expect(8, 0)
	expect(7, -1)
}
