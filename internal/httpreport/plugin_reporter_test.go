package httpreport

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

func TestPluginReporterUploadsRawPayload(t *testing.T) {
	var gotToken string
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agents/7/plugin-data" {
			t.Errorf("path = %s", r.URL.Path)
		}
		gotToken = r.Header.Get("X-Agent-Token")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"message":"ok","data":{"ok":true,"rows":2}}`))
	}))
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	client.SetAgentToken("agent-token")
	reporter := NewPluginReporter(client, func() uint64 { return 7 }, zap.NewNop())
	payload := []byte{0x78, 0x9c, 0x01, 0x02}
	if err := reporter.Report(payload, 10001); err != nil {
		t.Fatal(err)
	}
	if gotToken != "agent-token" {
		t.Fatalf("token = %q", gotToken)
	}
	if string(gotBody) != string(payload) {
		t.Fatalf("body = %x", gotBody)
	}
}

func TestPluginReporterSkipsUnregisteredAgent(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	reporter := NewPluginReporter(client, func() uint64 { return 0 }, zap.NewNop())
	if err := reporter.Report([]byte("x"), 1); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("unexpected upload for agent 0")
	}
}