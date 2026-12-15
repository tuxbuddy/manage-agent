package bridge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
)

func TestFetchOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("m 1\n"))
	}))
	defer srv.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	body, err := Fetch(context.Background(), client, srv.URL, 1024)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(body) != "m 1\n" {
		t.Errorf("body = %q", body)
	}
}

func TestFetchBoundedBody(t *testing.T) {
	big := strings.Repeat("x", 100_000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(big))
	}))
	defer srv.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	// 超限报错（ContentLength 已知 + LimitReader 双保险）
	if _, err := Fetch(context.Background(), client, srv.URL, 1024); err == nil {
		t.Errorf("Fetch(oversize) = nil error, want error")
	} else if !strings.Contains(err.Error(), "limit") {
		t.Errorf("oversize error lacks limit context: %v", err)
	}
	// 上限内正常
	if _, err := Fetch(context.Background(), client, srv.URL, 200_000); err != nil {
		t.Errorf("Fetch(within limit): %v", err)
	}
}

func TestFetchNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	if _, err := Fetch(context.Background(), client, srv.URL, 1024); err == nil {
		t.Errorf("Fetch(503) = nil error, want error")
	}
}

func TestFetchTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	defer srv.Close()
	client := &http.Client{Timeout: 50 * time.Millisecond}
	if _, err := Fetch(context.Background(), client, srv.URL, 1024); err == nil {
		t.Errorf("Fetch(timeout) = nil error, want error")
	}
}

func TestChunkItems(t *testing.T) {
	var metrics []*agent.Metric
	for i := 0; i < ChunkMetrics*2+1; i++ {
		metrics = append(metrics, &agent.Metric{})
	}
	items := chunkItems(metrics, 12345)
	if len(items) != 3 {
		t.Errorf("items = %d, want 3 (500+500+1)", len(items))
	}
	total := 0
	for _, it := range items {
		if it.TsNs != 12345 {
			t.Errorf("item TsNs = %d, want 12345", it.TsNs)
		}
		for _, g := range it.Groups {
			if g.Name != GroupName {
				t.Errorf("group name = %q, want %q", g.Name, GroupName)
			}
			total += len(g.Metrics)
		}
	}
	if total != ChunkMetrics*2+1 {
		t.Errorf("total metrics = %d, want %d", total, ChunkMetrics*2+1)
	}
}
