package httpreport

// k8s_client_test.go K8s 元数据上报客户端测试（manage-service#40）：
// 端点形态（agent 面 POST）与负载契约（资源元数据 + 结构化状态，无凭据）。

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/k8sreport"
)

func TestReportK8sResources(t *testing.T) {
	var gotPath string
	var gotMethod string
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,
		r *http.Request,
	) {
		gotPath = r.URL.Path
		gotMethod = r.Method
		body, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"code":0,"message":"success","data":{"ok":true}}`))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("client: %v", err)
	}

	report := k8sreport.Report{
		CollectedAt: time.Now().UTC(),
		Node: &k8sreport.NodeRecord{
			Name: "node-1", APIStatus: "unsupported",
			APIReason: k8sreport.ReasonNotConfigured,
		},
		Containers: []k8sreport.ContainerRecord{},
		Status: k8sreport.Status{
			ContainersSupported: false,
			ContainersReason:    k8sreport.ReasonSocketNotFound,
			NodeSupported:       false,
			NodeReason:          k8sreport.ReasonNotConfigured,
		},
	}
	if err := client.ReportK8sResources(context.Background(), 7, report); err != nil {
		t.Fatalf("report: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/agents/7/k8s-resources" {
		t.Fatalf("request = %s %s", gotMethod, gotPath)
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("payload: %v (%s)", err, body)
	}
	for _, key := range []string{"collected_at", "node", "containers", "status"} {
		if _, ok := payload[key]; !ok {
			t.Fatalf("payload missing %q: %s", key, body)
		}
	}
	// 负载无凭据字段（判据 2 的客户端侧保证）。
	lower := strings.ToLower(string(body))
	for _, forbidden := range []string{`"token`, `"credential`, `"kubeconfig`, `"secret`} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("payload carries credential field %q: %s", forbidden, body)
		}
	}
}
