package httpreport

// process_topk_loop_test.go 进程级 Top-K **上报面**的接线用例
// （manage-service#54）：客户端报文形态、逐快照推送的成败计数、
// 单指标失败不拖累另一个。采集面（/proc 解析与 Top-N）见
// process_topk_test.go，契约字节形态见其中的 TestProcessTopKContractShape。

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/oekit/logx"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/metrics"
)

// topkOKEnvelope 是控制面成功响应（call() 要求 envelope 可解析且 code=0）。
const topkOKEnvelope = `{"code":0,"message":"success","data":{}}`

// TestUploadTopKContract 断言客户端打出去的**报文形态**：方法、路径、
// 接入令牌头、以及逐字节的 JSON 负载（与控制面 toptelemetry 契约一致）。
func TestUploadTopKContract(t *testing.T) {
	var gotMethod, gotPath, gotToken string
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotToken = r.Header.Get("X-Agent-Token")
		gotBody, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(topkOKEnvelope))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{
		BaseURL: server.URL, AgentToken: "tok-1",
	})
	if err != nil {
		t.Fatalf("client: %v", err)
	}

	snap := TopKSnapshot{Metric: MetricProcessTopCPU, TS: 1700000000,
		Entries: []TopKEntry{{PID: 7, Comm: "cpu", Value: 10.5}}}
	if err := client.UploadTopK(context.Background(), 7, snap); err != nil {
		t.Fatalf("upload: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/agents/7/topk" {
		t.Fatalf("request = %s %s, want POST /api/v1/agents/7/topk", gotMethod, gotPath)
	}
	if gotToken != "tok-1" {
		t.Fatalf("X-Agent-Token = %q, want tok-1", gotToken)
	}
	want := `{"metric":"topk.process.cpu_pct","ts":1700000000,` +
		`"entries":[{"pid":7,"comm":"cpu","value":10.5}]}`
	if string(gotBody) != want {
		t.Fatalf("body = %s\nwant = %s", gotBody, want)
	}
}

// TestPushProcessTopKPushesEachSnapshot 一轮里的每个快照各发一次请求
// （契约一次一个 metric），成功计数按快照粒度 +1。
func TestPushProcessTopKPushesEachSnapshot(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(raw))
		mu.Unlock()
		_, _ = w.Write([]byte(topkOKEnvelope))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("client: %v", err)
	}

	before := testutil.ToFloat64(metrics.ProcessTopKPushTotal.WithLabelValues("success"))
	snaps := []TopKSnapshot{
		{Metric: MetricProcessTopCPU, TS: 1,
			Entries: []TopKEntry{{PID: 1, Comm: "a", Value: 1}}},
		{Metric: MetricProcessTopRSS, TS: 1,
			Entries: []TopKEntry{{PID: 1, Comm: "a", Value: 2}}},
	}
	pushProcessTopK(context.Background(), client, 7, snaps, logx.Nop())
	after := testutil.ToFloat64(metrics.ProcessTopKPushTotal.WithLabelValues("success"))
	if after-before != 2 {
		t.Fatalf("success counter delta = %v, want 2", after-before)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 {
		t.Fatalf("requests = %d, want 2", len(bodies))
	}
	if !strings.Contains(bodies[0], MetricProcessTopCPU) ||
		!strings.Contains(bodies[1], MetricProcessTopRSS) {
		t.Fatalf("bodies = %v, want one per metric", bodies)
	}
}

// TestPushProcessTopKFailureDoesNotBlockOthers 一个指标失败不拖累另一个：
// 失败计 error、成功计 success，两个请求都发出去（不因首败中断）。
func TestPushProcessTopKFailureDoesNotBlockOthers(t *testing.T) {
	var mu sync.Mutex
	n := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		first := n == 1
		mu.Unlock()
		if first {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"code":1,"message":"boom"}`))
			return
		}
		_, _ = w.Write([]byte(topkOKEnvelope))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("client: %v", err)
	}

	errBefore := testutil.ToFloat64(metrics.ProcessTopKPushTotal.WithLabelValues("error"))
	okBefore := testutil.ToFloat64(metrics.ProcessTopKPushTotal.WithLabelValues("success"))
	snaps := []TopKSnapshot{
		{Metric: MetricProcessTopCPU, TS: 1,
			Entries: []TopKEntry{{PID: 1, Comm: "a", Value: 1}}},
		{Metric: MetricProcessTopRSS, TS: 1,
			Entries: []TopKEntry{{PID: 1, Comm: "a", Value: 2}}},
	}
	pushProcessTopK(context.Background(), client, 7, snaps, logx.Nop())
	errAfter := testutil.ToFloat64(metrics.ProcessTopKPushTotal.WithLabelValues("error"))
	okAfter := testutil.ToFloat64(metrics.ProcessTopKPushTotal.WithLabelValues("success"))
	if errAfter-errBefore != 1 || okAfter-okBefore != 1 {
		t.Fatalf("counter delta error=%v success=%v, want 1/1",
			errAfter-errBefore, okAfter-okBefore)
	}
	mu.Lock()
	defer mu.Unlock()
	if n != 2 {
		t.Fatalf("requests = %d, want 2（失败不中断后续快照）", n)
	}
}
