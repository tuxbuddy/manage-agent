package relay_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
)

// issueIdentity 签发带自定义 CN 与 relay SAN URI 的节点证书，返回证书/私钥/序列号。
func (p *testPKI) issueIdentity(t *testing.T, cn, uriPath string) (string, string, string) {
	t.Helper()
	p.seq++
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	serial := big.NewInt(p.seq + 1000)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	if uriPath != "" {
		tmpl.URIs = []*url.URL{{Scheme: "relay", Path: uriPath}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatalf("sign node cert: %v", err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "node.crt")
	keyFile := filepath.Join(dir, "node.key")
	writePEM(t, certFile, "CERTIFICATE", der)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	writePEM(t, keyFile, "PRIVATE KEY", keyDER)
	return certFile, keyFile, serial.Text(16)
}

// writeRevocationList 生成由测试 CA 签发的 CRL 文件（serialHexes 为空表示空 CRL）。
func writeRevocationList(t *testing.T, path string, p *testPKI, serialHexes ...string) {
	t.Helper()
	entries := make([]x509.RevocationListEntry, 0, len(serialHexes))
	for _, hexSerial := range serialHexes {
		serial := new(big.Int)
		if _, ok := serial.SetString(hexSerial, 16); !ok {
			t.Fatalf("invalid serial %q", hexSerial)
		}
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   serial,
			RevocationTime: time.Now().Add(-time.Minute),
		})
	}
	tmpl := &x509.RevocationList{
		Number:                    big.NewInt(time.Now().UnixNano()),
		ThisUpdate:                time.Now().Add(-time.Minute),
		NextUpdate:                time.Now().Add(24 * time.Hour),
		RevokedCertificateEntries: entries,
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, p.caCert, p.caKey)
	if err != nil {
		t.Fatalf("create CRL: %v", err)
	}
	writePEM(t, path, "X509 CRL", der)
}

func TestVerifyIdentityAcceptsMatchingCertificates(t *testing.T) {
	pki := newTestPKI(t)
	addrA := freeAddr(t)
	certA, keyA, _ := pki.issueIdentity(t, "relay:/id/a", "/id/a")
	certB, keyB, _ := pki.issueIdentity(t, "relay:/id/a/b", "/id/a/b")
	limits := config.Limits{MaxStreams: 16, HopLimit: 8, OpenTimeoutMs: 1000}
	cfgA := config.Config{
		Enabled: true, NodeID: "/id/a", Listen: addrA, Limits: limits,
		Expose: []config.Expose{{Name: "http", Addr: "127.0.0.1:1"}},
		TLS:    config.TLSConfig{CAFile: pki.caFile, CertFile: certA, KeyFile: keyA, VerifyIdentity: true},
	}
	cfgB := config.Config{
		Enabled: true, NodeID: "/id/a/b", Limits: limits,
		Links: []config.Link{{PeerID: "/id/a", Addr: addrA, Dial: config.DialSelf}},
		TLS:   config.TLSConfig{CAFile: pki.caFile, CertFile: certB, KeyFile: keyB, VerifyIdentity: true},
	}
	a := startNode(t, cfgA)
	b := startNode(t, cfgB)
	waitFor(t, 5*time.Second, "matching identity tunnel established", func() bool {
		return a.node.Stats().Children == 1 && b.node.Stats().HasParent
	})
}

func TestVerifyIdentityRejectsMismatchedPeer(t *testing.T) {
	cases := []struct {
		name string
		cnA  string
		uriA string
		cnB  string
		uriB string
	}{
		{
			name: "server-cert-wrong-node-id",
			cnA:  "relay:/id/a/other", uriA: "/id/a/other",
			cnB: "relay:/id/a/b", uriB: "/id/a/b",
		},
		{
			name: "client-cert-cn-san-conflict",
			cnA:  "relay:/id/a", uriA: "/id/a",
			cnB: "relay:/id/a/b", uriB: "/id/a/wrong",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pki := newTestPKI(t)
			addrA := freeAddr(t)
			certA, keyA, _ := pki.issueIdentity(t, tc.cnA, tc.uriA)
			certB, keyB, _ := pki.issueIdentity(t, tc.cnB, tc.uriB)
			limits := config.Limits{MaxStreams: 16, HopLimit: 8, OpenTimeoutMs: 1000}
			cfgA := config.Config{
				Enabled: true, NodeID: "/id/a", Listen: addrA, Limits: limits,
				Expose: []config.Expose{{Name: "http", Addr: "127.0.0.1:1"}},
				TLS:    config.TLSConfig{CAFile: pki.caFile, CertFile: certA, KeyFile: keyA, VerifyIdentity: true},
			}
			cfgB := config.Config{
				Enabled: true, NodeID: "/id/a/b", Limits: limits,
				Links: []config.Link{{PeerID: "/id/a", Addr: addrA, Dial: config.DialSelf}},
				TLS:   config.TLSConfig{CAFile: pki.caFile, CertFile: certB, KeyFile: keyB, VerifyIdentity: true},
			}
			a := startNode(t, cfgA)
			b := startNode(t, cfgB)
			waitFor(t, 4*time.Second, "dial failure due to identity mismatch", func() bool {
				return b.node.Stats().DialFailures >= 1
			})
			if a.node.Stats().Children != 0 || b.node.Stats().HasParent {
				t.Fatalf("mismatched peer was accepted: A children=%d B hasParent=%v",
					a.node.Stats().Children, b.node.Stats().HasParent)
			}
		})
	}
}

func TestVerifyIdentityDisabledKeepsLegacyBehavior(t *testing.T) {
	// 默认 verify_identity=false：CN/SAN 不匹配也按 r32 仅 CA 校验放行。
	pki := newTestPKI(t)
	addrA := freeAddr(t)
	certA, keyA, _ := pki.issueIdentity(t, "legacy-a", "/wrong/a")
	certB, keyB, _ := pki.issueIdentity(t, "legacy-b", "/wrong/b")
	limits := config.Limits{MaxStreams: 16, HopLimit: 8, OpenTimeoutMs: 1000}
	cfgA := config.Config{
		Enabled: true, NodeID: "/id/a", Listen: addrA, Limits: limits,
		Expose: []config.Expose{{Name: "http", Addr: "127.0.0.1:1"}},
		TLS:    config.TLSConfig{CAFile: pki.caFile, CertFile: certA, KeyFile: keyA},
	}
	cfgB := config.Config{
		Enabled: true, NodeID: "/id/a/b", Limits: limits,
		Links: []config.Link{{PeerID: "/id/a", Addr: addrA, Dial: config.DialSelf}},
		TLS:   config.TLSConfig{CAFile: pki.caFile, CertFile: certB, KeyFile: keyB},
	}
	a := startNode(t, cfgA)
	b := startNode(t, cfgB)
	waitFor(t, 5*time.Second, "legacy tunnel established without identity check", func() bool {
		return a.node.Stats().Children == 1 && b.node.Stats().HasParent
	})
}

func TestCRLWatcherClosesEstablishedRevokedSession(t *testing.T) {
	pki := newTestPKI(t)
	addrA := freeAddr(t)
	certA, keyA, _ := pki.issueIdentity(t, "relay:/crlw/a", "/crlw/a")
	certB, keyB, serialB := pki.issueIdentity(t, "relay:/crlw/a/b", "/crlw/a/b")
	certC, keyC, _ := pki.issueIdentity(t, "relay:/crlw/a/c", "/crlw/a/c")
	crlFile := filepath.Join(t.TempDir(), "crl.pem")
	writeRevocationList(t, crlFile, pki)
	limits := config.Limits{MaxStreams: 16, HopLimit: 8, OpenTimeoutMs: 1000}
	cfgA := config.Config{
		Enabled: true, NodeID: "/crlw/a", Listen: addrA, Limits: limits,
		Expose: []config.Expose{{Name: "http", Addr: "127.0.0.1:1"}},
		TLS:    config.TLSConfig{CAFile: pki.caFile, CertFile: certA, KeyFile: keyA, CRLFile: crlFile},
	}
	cfgB := config.Config{
		Enabled: true, NodeID: "/crlw/a/b", Limits: limits,
		Links: []config.Link{{PeerID: "/crlw/a", Addr: addrA, Dial: config.DialSelf}},
		TLS:   config.TLSConfig{CAFile: pki.caFile, CertFile: certB, KeyFile: keyB},
	}
	cfgC := config.Config{
		Enabled: true, NodeID: "/crlw/a/c", Limits: limits,
		Links: []config.Link{{PeerID: "/crlw/a", Addr: addrA, Dial: config.DialSelf}},
		TLS:   config.TLSConfig{CAFile: pki.caFile, CertFile: certC, KeyFile: keyC},
	}
	a := startNode(t, cfgA)
	b := startNode(t, cfgB)
	c := startNode(t, cfgC)
	waitFor(t, 5*time.Second, "both child tunnels established", func() bool {
		return a.node.Stats().Children == 2 && b.node.Stats().HasParent && c.node.Stats().HasParent
	})

	// 运行中吊销 B：A 的 CRL 复查应主动断开 B 的既有会话，且不影响未吊销的 C。
	writeRevocationList(t, crlFile, pki, serialB)
	waitFor(t, 5*time.Second, "revoked child session closed without restart", func() bool {
		return a.node.Stats().Children == 1 && !b.node.Stats().HasParent
	})
	if !c.node.Stats().HasParent {
		t.Fatalf("unrelated child session C was closed")
	}
	waitFor(t, 8*time.Second, "revoked peer reconnect rejected", func() bool {
		return b.node.Stats().DialFailures >= 1
	})
	if a.node.Stats().Children != 1 || !c.node.Stats().HasParent || b.node.Stats().HasParent {
		t.Fatalf("post-revocation state: A children=%d B parent=%v C parent=%v",
			a.node.Stats().Children, b.node.Stats().HasParent, c.node.Stats().HasParent)
	}
}

func TestRelayHotReloadsRotatedCertificate(t *testing.T) {
	pki := newTestPKI(t)
	addrA := freeAddr(t)
	certA, keyA, oldSerial := pki.issueIdentity(t, "relay:/hot/a", "/hot/a")
	limits := config.Limits{MaxStreams: 16, HopLimit: 8, OpenTimeoutMs: 1000}
	cfgA := config.Config{
		Enabled: true, NodeID: "/hot/a", Listen: addrA, Limits: limits,
		Expose: []config.Expose{{Name: "http", Addr: "127.0.0.1:1"}},
		TLS:    config.TLSConfig{CAFile: pki.caFile, CertFile: certA, KeyFile: keyA, VerifyIdentity: true},
	}
	startNode(t, cfgA)

	// 覆盖证书/私钥文件模拟控制面轮换（同身份新序列），不重启节点。
	newCert, newKey, newSerial := pki.issueIdentity(t, "relay:/hot/a", "/hot/a")
	certPEM, err := os.ReadFile(newCert)
	if err != nil {
		t.Fatalf("read rotated cert: %v", err)
	}
	keyPEM, err := os.ReadFile(newKey)
	if err != nil {
		t.Fatalf("read rotated key: %v", err)
	}
	if err := os.WriteFile(certA, certPEM, 0o600); err != nil {
		t.Fatalf("overwrite cert: %v", err)
	}
	if err := os.WriteFile(keyA, keyPEM, 0o600); err != nil {
		t.Fatalf("overwrite key: %v", err)
	}

	clientCert, clientKey, _ := pki.issueIdentity(t, "relay:/hot/a/b", "/hot/a/b")
	clientPair, err := tls.LoadX509KeyPair(clientCert, clientKey)
	if err != nil {
		t.Fatalf("load client keypair: %v", err)
	}
	caPEM, err := os.ReadFile(pki.caFile)
	if err != nil {
		t.Fatalf("read CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatalf("invalid CA PEM")
	}
	conn, err := tls.Dial("tcp", addrA, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      pool,
		ServerName:   "localhost",
		Certificates: []tls.Certificate{clientPair},
	})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	defer conn.Close()
	peerCerts := conn.ConnectionState().PeerCertificates
	if len(peerCerts) == 0 {
		t.Fatalf("server presented no certificate")
	}
	gotSerial := peerCerts[0].SerialNumber.Text(16)
	if gotSerial != newSerial || gotSerial == oldSerial {
		t.Fatalf("server certificate serial = %s, want rotated %s (old %s)", gotSerial, newSerial, oldSerial)
	}
}

func TestCRLRejectsRevokedPeerAfterReload(t *testing.T) {
	pki := newTestPKI(t)
	addrA := freeAddr(t)
	certA, keyA, _ := pki.issueIdentity(t, "relay:/crl/a", "/crl/a")
	certB, keyB, serialB := pki.issueIdentity(t, "relay:/crl/a/b", "/crl/a/b")
	crlFile := filepath.Join(t.TempDir(), "crl.pem")
	writeRevocationList(t, crlFile, pki)
	limits := config.Limits{MaxStreams: 16, HopLimit: 8, OpenTimeoutMs: 1000}
	cfgA := config.Config{
		Enabled: true, NodeID: "/crl/a", Listen: addrA, Limits: limits,
		Expose: []config.Expose{{Name: "http", Addr: "127.0.0.1:1"}},
		TLS:    config.TLSConfig{CAFile: pki.caFile, CertFile: certA, KeyFile: keyA, CRLFile: crlFile},
	}
	cfgB := config.Config{
		Enabled: true, NodeID: "/crl/a/b", Limits: limits,
		Links: []config.Link{{PeerID: "/crl/a", Addr: addrA, Dial: config.DialSelf}},
		TLS:   config.TLSConfig{CAFile: pki.caFile, CertFile: certB, KeyFile: keyB},
	}
	a := startNode(t, cfgA)
	b := startNode(t, cfgB)
	waitFor(t, 5*time.Second, "tunnel before revocation", func() bool {
		return a.node.Stats().Children == 1 && b.node.Stats().HasParent
	})
	b.stop()

	// 更新 CRL 吊销 B 的证书（A 运行中按文件 mtime/size 重载），重启 B 后新握手被拒。
	writeRevocationList(t, crlFile, pki, serialB)
	if _, err := os.Stat(crlFile); err != nil {
		t.Fatalf("stat CRL: %v", err)
	}
	b2 := startNode(t, cfgB)
	waitFor(t, 5*time.Second, "dial failure due to revoked peer cert", func() bool {
		return b2.node.Stats().DialFailures >= 1
	})
	if a.node.Stats().Children != 0 || b2.node.Stats().HasParent {
		t.Fatalf("revoked peer was accepted: A children=%d B hasParent=%v",
			a.node.Stats().Children, b2.node.Stats().HasParent)
	}
}
