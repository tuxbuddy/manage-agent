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
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
	report, restart := executePluginConfigure(context.Background(), cfg, dataDir, "relay",
		pluginActionPayload{Plugin: "relay", Action: "configure", Config: incoming, CertificateID: 99}, client, 7)
	if report.Status != "success" || !restart {
		t.Fatalf("configure report = %+v restart=%v", report, restart)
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
		pluginActionPayload{Plugin: "other", Action: "configure", Config: "name: other\n", CertificateID: 99}, client, 7)
	if report2.Status == "success" || !strings.Contains(report2.Message, "relay") {
		t.Fatalf("non-relay certificate configure = %+v", report2)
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
