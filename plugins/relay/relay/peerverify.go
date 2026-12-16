package relay

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// verifyPeerCertificate 在 TLS 握手完成后按配置校验对端证书：CRL 吊销检查
// 与（可选）证书身份 == 期望 node_id 绑定；任一失败 fail-closed。
func (n *Node) verifyPeerCertificate(conn net.Conn, expectedNodeID string) error {
	if !n.cfg.TLS.VerifyIdentity && n.crl == nil {
		return nil
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return fmt.Errorf("peer certificate verification requires TLS")
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("peer certificate is missing")
	}
	cert := state.PeerCertificates[0]
	if n.crl != nil {
		if err := n.crl.check(cert); err != nil {
			return err
		}
	}
	if n.cfg.TLS.VerifyIdentity {
		if err := verifyRelayCertIdentity(cert, expectedNodeID); err != nil {
			return err
		}
	}
	return nil
}

// verifyRelayCertIdentity 校验对端证书身份与握手声称的 node_id 一致
// （manage-service#81）。身份编码：
//   - SAN URI: relay://<node_id>（例如 relay:///dc1/relay-b）
//   - CN: relay:<node_id>（例如 relay:/dc1/relay-b）
//
// 证书存在多个 relay 身份候选时必须全部等于期望值；没有任何候选或任一
// 候选不一致都 fail-closed。
func verifyRelayCertIdentity(cert *x509.Certificate, expected string) error {
	if cert == nil {
		return fmt.Errorf("peer certificate is missing")
	}
	expected = strings.TrimSpace(expected)
	if expected == "" {
		return fmt.Errorf("expected peer node_id is empty")
	}
	candidates := make([]string, 0, 2)
	for _, u := range cert.URIs {
		if u == nil || !strings.EqualFold(u.Scheme, "relay") {
			continue
		}
		var candidate string
		switch {
		case u.Opaque != "":
			candidate = u.Opaque
		case u.Host != "":
			candidate = "/" + u.Host + u.Path
		default:
			candidate = u.Path
		}
		candidate = strings.TrimSpace(candidate)
		if candidate != "" {
			candidates = append(candidates, candidate)
		}
	}
	cn := strings.TrimSpace(cert.Subject.CommonName)
	if strings.HasPrefix(cn, "relay:") {
		rest := strings.TrimPrefix(cn, "relay:")
		rest = strings.TrimPrefix(rest, "//")
		if rest != "" {
			candidates = append(candidates, rest)
		}
	}
	if len(candidates) == 0 {
		return fmt.Errorf("peer certificate has no relay node identity (want %q)", expected)
	}
	for _, candidate := range candidates {
		if candidate != expected {
			return fmt.Errorf("peer certificate node identity %q does not match expected %q", candidate, expected)
		}
	}
	return nil
}

// crlChecker 按文件 mtime/size 惰性重载 CRL，并在每次握手前校验对端证书序列号
// 未出现在吊销列表（CRL 文件缺失/非法/签名不匹配/过期均 fail-closed）。
type crlChecker struct {
	path string
	ca   *x509.Certificate

	mu      sync.Mutex
	crl     *x509.RevocationList
	modTime time.Time
	size    int64
}

func newCRLChecker(path string, ca *x509.Certificate) (*crlChecker, error) {
	if ca == nil {
		return nil, fmt.Errorf("CRL verification requires a CA certificate")
	}
	checker := &crlChecker{path: strings.TrimSpace(path), ca: ca}
	if err := checker.reloadLocked(); err != nil {
		return nil, err
	}
	return checker, nil
}

func (c *crlChecker) reloadLocked() error {
	info, err := os.Stat(c.path)
	if err != nil {
		return fmt.Errorf("stat CRL file: %w", err)
	}
	raw, err := os.ReadFile(c.path)
	if err != nil {
		return fmt.Errorf("read CRL file: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "X509 CRL" {
		return fmt.Errorf("CRL file %s contains no X509 CRL PEM block", c.path)
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse CRL: %w", err)
	}
	if err := crl.CheckSignatureFrom(c.ca); err != nil {
		return fmt.Errorf("verify CRL signature: %w", err)
	}
	if !crl.NextUpdate.IsZero() && time.Now().After(crl.NextUpdate) {
		return fmt.Errorf("CRL nextUpdate %s is in the past", crl.NextUpdate.UTC().Format(time.RFC3339))
	}
	c.crl = crl
	c.modTime = info.ModTime()
	c.size = info.Size()
	return nil
}

func (c *crlChecker) check(cert *x509.Certificate) error {
	if cert == nil {
		return fmt.Errorf("peer certificate is missing")
	}
	rl, err := c.snapshot()
	if err != nil {
		return err
	}
	if crlHasSerial(rl, cert.SerialNumber) {
		return fmt.Errorf("peer certificate serial %s is revoked", cert.SerialNumber.Text(16))
	}
	return nil
}

// snapshot 返回当前有效 CRL：按文件 mtime/size 惰性重载，并始终校验
// nextUpdate 未过期（即使文件未变化，过期后也 fail-closed）。
func (c *crlChecker) snapshot() (*x509.RevocationList, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, err := os.Stat(c.path)
	if err != nil {
		return nil, fmt.Errorf("stat CRL file: %w", err)
	}
	if c.crl == nil || !info.ModTime().Equal(c.modTime) || info.Size() != c.size {
		if err := c.reloadLocked(); err != nil {
			return nil, err
		}
	}
	if c.crl == nil {
		return nil, fmt.Errorf("CRL is not loaded")
	}
	if !c.crl.NextUpdate.IsZero() && time.Now().After(c.crl.NextUpdate) {
		return nil, fmt.Errorf("CRL nextUpdate %s is in the past", c.crl.NextUpdate.UTC().Format(time.RFC3339))
	}
	return c.crl, nil
}

// crlHasSerial 判断序列号是否出现在吊销列表。
func crlHasSerial(crl *x509.RevocationList, serial *big.Int) bool {
	if crl == nil || serial == nil {
		return false
	}
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber != nil && entry.SerialNumber.Cmp(serial) == 0 {
			return true
		}
	}
	return false
}
