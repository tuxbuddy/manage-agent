package httpreport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/heartbeat"
)

func TestClientRegisterHeartbeatPullAck(t *testing.T) {
	var (
		registerHeader string
		registerToken  string
		identity       Identity
		heartbeatAuth  string
		ackStatus      string
		ackMessage     string
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/register", func(w http.ResponseWriter, r *http.Request) {
		registerHeader = r.Header.Get("X-Agent-Token")
		registerToken = r.Header.Get("X-Register-Token")
		_ = json.NewDecoder(r.Body).Decode(&identity)
		_, _ = w.Write([]byte(`{"code":0,"data":{"agent":{"id":7},"agent_token":"mat_issued"}}`))
	})
	mux.HandleFunc("/api/v1/agents/7/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		heartbeatAuth = r.Header.Get("X-Agent-Token")
		_, _ = w.Write([]byte(`{"code":0,"data":{"agent":{"id":7}}}`))
	})
	mux.HandleFunc("/api/v1/agents/7/repository-configs", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Agent-Token") != "mat_issued" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":1002,"message":"invalid agent token"}`))
			return
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{"list":[{
			"distribution_id":9,"repository_id":3,"repository_name":"el9","package_format":"rpm",
			"revision":"rev-1","status":"pending",
			"config":{"package_format":"rpm","revision":"rev-1","revision_url":"http://cp/repo/3/revisions/rev-1",
				"signed":false,"files":[{"path":"/etc/yum.repos.d/manage-repo-3.repo","content":"[x]\n","mode":"0644"}],
				"commands":["dnf makecache"]}}]}}`))
	})
	mux.HandleFunc("/api/v1/agents/7/repository-configs/9/ack", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		ackStatus, ackMessage = body.Status, body.Message
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	input := Identity{AgentUUID: "uuid-1", Hostname: "node-a", MAC: "aa:bb:cc:dd:ee:01",
		OSFamily: "rhel", Arch: "x86_64", AgentVersion: "0.2.0"}
	result, err := client.Register(context.Background(), input, "mrt_one-time")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if result.AgentID != 7 || result.AgentToken != "mat_issued" {
		t.Fatalf("unexpected register result: %+v", result)
	}
	if registerToken != "mrt_one-time" || registerHeader != "mrt_one-time" {
		t.Fatalf("register token headers = %q / %q", registerToken, registerHeader)
	}
	if identity.AgentUUID != "uuid-1" || identity.Arch != "x86_64" {
		t.Fatalf("unexpected identity: %+v", identity)
	}

	if err := client.Heartbeat(context.Background(), 7, "0.2.0"); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if heartbeatAuth != "mat_issued" {
		t.Fatalf("heartbeat token = %q", heartbeatAuth)
	}

	items, err := client.RepositoryConfigs(context.Background(), 7)
	if err != nil {
		t.Fatalf("pull configs: %v", err)
	}
	if len(items) != 1 || items[0].DistributionID != 9 || items[0].Config == nil ||
		items[0].Config.Files[0].Path != "/etc/yum.repos.d/manage-repo-3.repo" {
		t.Fatalf("unexpected configs: %+v", items)
	}

	if err := client.Ack(context.Background(), 7, 9, "applied", "dnf makecache ok"); err != nil {
		t.Fatalf("ack: %v", err)
	}
	if ackStatus != "applied" || ackMessage != "dnf makecache ok" {
		t.Fatalf("ack body = %q / %q", ackStatus, ackMessage)
	}
}

func TestClientPropagatesServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":1002,"message":"invalid agent token"}`))
	}))
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	err = client.Heartbeat(context.Background(), 1, "0.2.0")
	if err == nil || !strings.Contains(err.Error(), "invalid agent token") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNewClientValidation(t *testing.T) {
	if _, err := NewClient(config.ControlPlaneConfig{BaseURL: ""}); err == nil {
		t.Fatal("empty base url accepted")
	}
	if _, err := NewClient(config.ControlPlaneConfig{BaseURL: "ftp://example.com"}); err == nil {
		t.Fatal("non-http base url accepted")
	}
	if _, err := NewClient(config.ControlPlaneConfig{BaseURL: "http://127.0.0.1",
		ClientCertFile: "/tmp/cert.pem"}); err == nil {
		t.Fatal("client cert without key accepted")
	}
}

// TestHeartbeat_CarriesPersistenceStats 验证 HTTP 心跳体携带
// persistence_stats 块（#42 验收：丢弃/驱逐/降级计数随心跳上报，
// 控制面可查询）。载荷形态 = agent_version + 各观测块。
func TestHeartbeat_CarriesPersistenceStats(t *testing.T) {
	var heartbeatBody map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/42/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&heartbeatBody)
		_, _ = w.Write([]byte(`{"code":0,"data":null}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	// 注册一份假统计源，模拟 ReportSpool 已构造。
	heartbeat.RegisterStats(heartbeat.MechanismReportSpool, func() heartbeat.MechanismStats {
		return heartbeat.MechanismStats{
			Mechanism:     heartbeat.MechanismReportSpool,
			LimitEntries:  10000,
			LimitBytes:    256 << 20,
			UsedEntries:   5,
			UsedBytes:     2048,
			DroppedTotal:  3,
			EvictedTotal:  1,
			DroppedByType: map[string]int64{"report": 3},
			EvictedByType: map[string]int64{"report": 1},
			Degraded:      false,
			Watermark:     true,
			RetainSec:     7200,
		}
	})
	t.Cleanup(func() { heartbeat.UnregisterStats(heartbeat.MechanismReportSpool) })

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Heartbeat(context.Background(), 42, "v0.0.0"); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}

	if heartbeatBody["agent_version"] != "v0.0.0" {
		t.Fatalf("agent_version = %v", heartbeatBody["agent_version"])
	}
	raw, err := json.Marshal(heartbeatBody["persistence_stats"])
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var stats []struct {
		Mechanism     string           `json:"mechanism"`
		LimitEntries  int64            `json:"limit_entries"`
		LimitBytes    int64            `json:"limit_bytes"`
		UsedEntries   int64            `json:"used_entries"`
		UsedBytes     int64            `json:"used_bytes"`
		DroppedTotal  int64            `json:"dropped_total"`
		EvictedTotal  int64            `json:"evicted_total"`
		Degraded      bool             `json:"degraded"`
		Watermark     bool             `json:"watermark"`
		RetainSec     int64            `json:"retain_sec"`
		DroppedByType map[string]int64 `json:"dropped_by_type"`
	}
	if err := json.Unmarshal(raw, &stats); err != nil {
		t.Fatalf("unmarshal persistence_stats: %v (raw=%s)", err, raw)
	}
	if len(stats) != 1 {
		t.Fatalf("persistence_stats len = %d, want 1 (raw=%s)", len(stats), raw)
	}
	st := stats[0]
	if st.Mechanism != heartbeat.MechanismReportSpool ||
		st.LimitEntries != 10000 || st.UsedEntries != 5 ||
		st.DroppedTotal != 3 || st.EvictedTotal != 1 ||
		!st.Watermark || st.Degraded || st.RetainSec != 7200 ||
		st.DroppedByType["report"] != 3 {
		t.Fatalf("stats = %+v", st)
	}
}
