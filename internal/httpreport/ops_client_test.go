package httpreport

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/yi-nology/manage-agent/internal/config"
)

func TestOpsClientInventoryMetricsAndArtifact(t *testing.T) {
	var reported OpsReport
	var inventory Inventory
	var metrics map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agents/7/ops-tasks", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Agent-Token") != "agent-token" {
			t.Errorf("missing agent token")
		}
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"list":[{"target_id":3,"task_id":9,"action":"restart","payload":{"reason":"x"},"timeout_sec":30}]}}`))
	})
	mux.HandleFunc("/api/v1/agents/7/ops-tasks/3/result", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&reported)
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"ok":true}}`))
	})
	mux.HandleFunc("/api/v1/agents/7/inventory", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&inventory)
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"ok":true}}`))
	})
	mux.HandleFunc("/api/v1/agents/7/metrics", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&metrics)
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"accepted":1}}`))
	})
	mux.HandleFunc("/api/v1/agents/7/artifacts/9/download", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("artifact-bytes"))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL, AgentToken: "agent-token"})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	ctx := context.Background()
	tasks, err := client.OpsTasks(ctx, 7, 5)
	if err != nil || len(tasks) != 1 || tasks[0].Action != "restart" || tasks[0].TargetID != 3 {
		t.Fatalf("ops tasks = %+v err %v", tasks, err)
	}
	if err := client.ReportOps(ctx, 7, 3, OpsReport{Status: "success", Message: "ok"}); err != nil {
		t.Fatalf("report: %v", err)
	}
	if reported.Status != "success" || reported.Message != "ok" {
		t.Fatalf("reported = %+v", reported)
	}
	if err := client.UploadInventory(ctx, 7, Inventory{OSKernel: "6.6", CPUCount: 4,
		Packages: []InventoryPackage{{Name: "nginx", Version: "1.24"}}}); err != nil {
		t.Fatalf("inventory: %v", err)
	}
	if inventory.OSKernel != "6.6" || len(inventory.Packages) != 1 {
		t.Fatalf("inventory = %+v", inventory)
	}
	if err := client.UploadMetrics(ctx, 7, []MetricSample{{Metric: "cpu_usage", Value: 12.5}}); err != nil {
		t.Fatalf("metrics: %v", err)
	}
	samples, _ := metrics["samples"].([]any)
	if len(samples) != 1 {
		t.Fatalf("metrics payload = %+v", metrics)
	}
	var buf bytes.Buffer
	if err := client.DownloadArtifact(ctx, 7, 9, &buf); err != nil {
		t.Fatalf("download: %v", err)
	}
	if buf.String() != "artifact-bytes" {
		t.Fatalf("download = %q", buf.String())
	}
}
