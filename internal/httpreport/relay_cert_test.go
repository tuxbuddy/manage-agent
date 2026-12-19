package httpreport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

func testSelfSignedPEM(t *testing.T, cn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

func TestPluginConfigureInstallsRelayCertificate(t *testing.T) {
	certPEM, keyPEM := testSelfSignedPEM(t, "relay:/dc1/b")
	caPEM, _ := testSelfSignedPEM(t, "test-ca")
	crlPEM := "-----BEGIN X509 CRL-----\nTESTCRL\n-----END X509 CRL-----\n"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agents/7/relay-certificates/99" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Agent-Token") != "agent-token" {
			t.Errorf("missing/invalid agent token header: %q", r.Header.Get("X-Agent-Token"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0, "message": "ok",
			"data": map[string]any{
				"serial": "99ab", "fingerprint": "ff00",
				"node_id":     "/dc1/b",
				"not_before":  time.Now().Add(-time.Hour).Format(time.RFC3339),
				"not_after":   time.Now().Add(time.Hour).Format(time.RFC3339),
				"ca_cert_pem": caPEM, "cert_pem": certPEM, "key_pem": keyPEM, "crl_pem": crlPEM,
			},
		})
	}))
	defer server.Close()

	dataDir := t.TempDir()
	confDir := t.TempDir()
	existing := "name: relay\nexec_path: /opt/manage-agent/plugins/relay/relay\nenable: false\nrelay:\n  enabled: false\n"
	if err := os.WriteFile(filepath.Join(confDir, "relay.yaml"), []byte(existing), 0o644); err != nil {
		t.Fatalf("write relay.yaml: %v", err)
	}
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL, AgentToken: "agent-token"})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	incoming := "name: relay\nenable: true\nrelay:\n  enabled: true\n  node_id: /dc1/b\n  tls:\n    verify_identity: true\n"
	cfg := config.ControlPlaneConfig{PluginsConfDir: confDir, AllowPluginManagement: true}
	controller := &fakePluginController{}
	report, restart := executePluginConfigure(context.Background(), cfg, dataDir, "relay",
		pluginActionPayload{Plugin: "relay", Action: "configure", Config: incoming, CertificateID: 99}, client, 7, controller)
	if report.Status != "success" || restart || controller.reloadCount != 1 {
		t.Fatalf("configure report = %+v restart=%v reloads=%d", report, restart, controller.reloadCount)
	}

	tlsDir := filepath.Join(dataDir, "relay", "tls")
	expected := map[string]string{
		"ca.crt":    caPEM,
		"relay.crt": certPEM,
		"relay.key": keyPEM,
		"crl.pem":   crlPEM,
	}
	for name, want := range expected {
		path := filepath.Join(tlsDir, name)
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatalf("stat %s: %v", path, statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 600", name, info.Mode().Perm())
		}
		got, readErr := os.ReadFile(path)
		if readErr != nil || string(got) != want {
			t.Fatalf("%s content mismatch: %v", name, readErr)
		}
	}
	info, err := os.Stat(tlsDir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("tls dir mode = %o err=%v, want 700", info.Mode().Perm(), err)
	}

	mergedRaw, err := os.ReadFile(filepath.Join(confDir, "relay.yaml"))
	if err != nil {
		t.Fatalf("read relay.yaml: %v", err)
	}
	merged := string(mergedRaw)
	for _, want := range []string{
		"ca_file: " + filepath.Join(tlsDir, "ca.crt"),
		"cert_file: " + filepath.Join(tlsDir, "relay.crt"),
		"key_file: " + filepath.Join(tlsDir, "relay.key"),
		"crl_file: " + filepath.Join(tlsDir, "crl.pem"),
		"verify_identity: true",
		"exec_path: /opt/manage-agent/plugins/relay/relay",
	} {
		if !strings.Contains(merged, want) {
			t.Fatalf("merged relay.yaml missing %q:\n%s", want, merged)
		}
	}
	var result map[string]any
	if err := json.Unmarshal(report.Result, &result); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if result["certificate_serial"] != "99ab" || result["certificate_fingerprint"] != "ff00" {
		t.Fatalf("result cert metadata = %+v", result)
	}

	// certificate_id 只允许 relay 插件。
	if err := os.WriteFile(filepath.Join(confDir, "other.yaml"), []byte("name: other\n"), 0o644); err != nil {
		t.Fatalf("write other.yaml: %v", err)
	}
	report2, _ := executePluginConfigure(context.Background(), cfg, dataDir, "other",
		pluginActionPayload{Plugin: "other", Action: "configure", Config: "name: other\n", CertificateID: 99}, client, 7, controller)
	if report2.Status == "success" || !strings.Contains(report2.Message, "relay") {
		t.Fatalf("non-relay certificate configure = %+v", report2)
	}
}

func TestPluginConfigureCertificateRotationSkipsRestart(t *testing.T) {
	certPEM1, keyPEM1 := testSelfSignedPEM(t, "relay:/dc1/rot")
	certPEM2, keyPEM2 := testSelfSignedPEM(t, "relay:/dc1/rot")
	caPEM, _ := testSelfSignedPEM(t, "test-ca")
	crl1 := "-----BEGIN X509 CRL-----\nCRL1\n-----END X509 CRL-----\n"
	crl2 := "-----BEGIN X509 CRL-----\nCRL2\n-----END X509 CRL-----\n"
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agents/7/relay-certificates/99" {
			http.NotFound(w, r)
			return
		}
		certPEM, keyPEM, crlPEM, serial := certPEM1, keyPEM1, crl1, "aa"
		if calls.Add(1) > 1 {
			certPEM, keyPEM, crlPEM, serial = certPEM2, keyPEM2, crl2, "bb"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0, "message": "ok",
			"data": map[string]any{
				"serial": serial, "fingerprint": "fp-" + serial,
				"node_id":     "/dc1/rot",
				"not_before":  time.Now().Add(-time.Hour).Format(time.RFC3339),
				"not_after":   time.Now().Add(time.Hour).Format(time.RFC3339),
				"ca_cert_pem": caPEM, "cert_pem": certPEM, "key_pem": keyPEM, "crl_pem": crlPEM,
			},
		})
	}))
	defer server.Close()

	dataDir := t.TempDir()
	confDir := t.TempDir()
	existing := "name: relay\nexec_path: /opt/manage-agent/plugins/relay/relay\nenable: false\nrelay:\n  enabled: false\n"
	if err := os.WriteFile(filepath.Join(confDir, "relay.yaml"), []byte(existing), 0o644); err != nil {
		t.Fatalf("write relay.yaml: %v", err)
	}
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL, AgentToken: "agent-token"})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	incoming := "name: relay\nenable: true\nrelay:\n  enabled: true\n  node_id: /dc1/rot\n  tls:\n    verify_identity: true\n"
	cfg := config.ControlPlaneConfig{PluginsConfDir: confDir, AllowPluginManagement: true}
	payload := pluginActionPayload{Plugin: "relay", Action: "configure", Config: incoming, CertificateID: 99}

	controller := &fakePluginController{}
	// 首次配置：清单实际变化（enable/relay 段）→ 仅热重载目标插件，不重启 agent。
	report1, restart1 := executePluginConfigure(context.Background(), cfg, dataDir, "relay", payload, client, 7, controller)
	if report1.Status != "success" || restart1 || controller.reloadCount != 1 {
		t.Fatalf("first configure report=%+v restart=%v reloads=%d", report1, restart1, controller.reloadCount)
	}

	// 第二次仅轮换证书：合并后的插件配置语义未变 → 连插件重启都不需要，证书文件原地更新。
	report2, restart2 := executePluginConfigure(context.Background(), cfg, dataDir, "relay", payload, client, 7, controller)
	if report2.Status != "success" || restart2 || controller.reloadCount != 1 {
		t.Fatalf("rotation configure report=%+v restart=%v reloads=%d", report2, restart2, controller.reloadCount)
	}
	if !strings.Contains(report2.Message, "in place") {
		t.Fatalf("rotation message = %q, want in-place reload", report2.Message)
	}
	var result map[string]any
	if err := json.Unmarshal(report2.Result, &result); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if result["restart"] != false || result["certificate_serial"] != "bb" {
		t.Fatalf("rotation result = %+v", result)
	}
	tlsDir := filepath.Join(dataDir, "relay", "tls")
	for name, want := range map[string]string{
		"relay.crt": certPEM2,
		"relay.key": keyPEM2,
		"crl.pem":   crl2,
	} {
		got, readErr := os.ReadFile(filepath.Join(tlsDir, name))
		if readErr != nil || string(got) != want {
			t.Fatalf("%s not updated on rotation: err=%v", name, readErr)
		}
	}
}

func TestRefreshRelayCRL(t *testing.T) {
	var requests atomic.Int32
	crlBody := "-----BEGIN X509 CRL-----\nNEWCRL\n-----END X509 CRL-----\n"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent-ca/crl" {
			http.NotFound(w, r)
			return
		}
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(crlBody))
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	dataDir := t.TempDir()

	// 未启用控制面中继证书（无 crl.pem）时零请求。
	if err := refreshRelayCRL(context.Background(), client, dataDir); err != nil {
		t.Fatalf("refresh without crl file: %v", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("CRL endpoint called %d times without relay cert files", requests.Load())
	}

	crlPath := filepath.Join(dataDir, "relay", "tls", "crl.pem")
	if err := os.MkdirAll(filepath.Dir(crlPath), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(crlPath, []byte("old"), 0o600); err != nil {
		t.Fatalf("write old crl: %v", err)
	}
	if err := refreshRelayCRL(context.Background(), client, dataDir); err != nil {
		t.Fatalf("refresh relay CRL: %v", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("CRL requests = %d, want 1", requests.Load())
	}
	got, err := os.ReadFile(crlPath)
	if err != nil || string(got) != crlBody {
		t.Fatalf("crl content = %q err=%v", got, err)
	}
	if info, err := os.Stat(crlPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("crl mode = %o err=%v, want 600", info.Mode().Perm(), err)
	}
	// 内容未变化时再次刷新保持成功且内容一致（执行原子写路径校验）。
	if err := refreshRelayCRL(context.Background(), client, dataDir); err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	if info, err := os.Stat(crlPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("crl mode after second refresh = %o err=%v", info.Mode().Perm(), err)
	}
}

// TestFetchCRLIfModified 条件请求（#122）：首次 200 + ETag；携带
// If-None-Match 的下一次请求命中 304 → notModified=true、零载荷；
// CRL 变化后 ETag 更新、重新返回 200 全量。
func TestFetchCRLIfModified(t *testing.T) {
	const crlV1 = "-----BEGIN X509 CRL-----V1-----"
	const crlV2 = "-----BEGIN X509 CRL-----V2-----"
	etag := `"crl-1"`
	var mu sync.Mutex
	var seenIfNoneMatch []string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agent-ca/crl", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenIfNoneMatch = append(seenIfNoneMatch, r.Header.Get("If-None-Match"))
		current := crlV1
		if etag == `"crl-2"` {
			current = crlV2
		}
		mu.Unlock()
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_, _ = w.Write([]byte(current))
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	body, notModified, err := client.FetchCRLIfModified(context.Background())
	if err != nil || notModified || string(body) != crlV1 {
		t.Fatalf("first fetch: body=%q notModified=%v err=%v", body, notModified, err)
	}
	// 第二次：验证器命中 304。
	body, notModified, err = client.FetchCRLIfModified(context.Background())
	if err != nil || !notModified || body != nil {
		t.Fatalf("second fetch: body=%q notModified=%v err=%v, want 304", body, notModified, err)
	}
	// CRL 更新：ETag 变化后恢复 200 全量。
	mu.Lock()
	etag = `"crl-2"`
	mu.Unlock()
	body, notModified, err = client.FetchCRLIfModified(context.Background())
	if err != nil || notModified || string(body) != crlV2 {
		t.Fatalf("third fetch: body=%q notModified=%v err=%v", body, notModified, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenIfNoneMatch) != 3 || seenIfNoneMatch[0] != "" ||
		seenIfNoneMatch[1] != `"crl-1"` || seenIfNoneMatch[2] != `"crl-1"` {
		t.Fatalf("If-None-Match sequence = %v", seenIfNoneMatch)
	}
}

// 控制面错误体的 trace_id 每次请求不同，FetchCRL 返回的错误必须只含稳定的
// HTTP 状态与业务 message，否则刷新循环的错误去重会失效、每 30s 刷 WARN。
func TestFetchCRLErrorIgnoresTraceID(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agent-ca/crl" {
			http.NotFound(w, r)
			return
		}
		n := calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 1001, "data": nil,
			"message":  "agent certificate authority is not configured",
			"trace_id": fmt.Sprintf("trace-%d", n),
		})
	}))
	defer server.Close()
	client, err := NewClient(config.ControlPlaneConfig{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	_, err1 := client.FetchCRL(context.Background())
	_, err2 := client.FetchCRL(context.Background())
	if err1 == nil || err2 == nil {
		t.Fatalf("FetchCRL errors = %v, %v; want non-nil", err1, err2)
	}
	if err1.Error() != err2.Error() {
		t.Fatalf("error text changed across trace_id: %q vs %q", err1.Error(), err2.Error())
	}
	if strings.Contains(err1.Error(), "trace-") {
		t.Fatalf("error leaks volatile trace_id: %q", err1.Error())
	}
	if !strings.Contains(err1.Error(), "HTTP 400") || !strings.Contains(err1.Error(), "agent certificate authority is not configured") {
		t.Fatalf("error lost status/message context: %q", err1.Error())
	}
}
