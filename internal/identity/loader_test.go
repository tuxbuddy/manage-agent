// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package identity_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yi-nology/manage-agent/internal/identity"
)

// writeCertWithCN 在 dir/client.crt 处写入一份自签名证书，其 Subject.CommonName 为 cn。
// 它仅用于测试 — 不构造任何信任链，只关心 PEM/DER 解析路径以及 CN 字段。
func writeCertWithCN(t *testing.T, dir, cn string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa keygen: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, "client.crt"), pemBytes, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
}

func TestLoadAgentID_HappyPath(t *testing.T) {
	dir := t.TempDir()
	const want uint64 = 9202868875610346114
	writeCertWithCN(t, dir, "9202868875610346114")

	got, err := identity.LoadAgentID(dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != want {
		t.Fatalf("agent_id mismatch: got=%d want=%d", got, want)
	}
}

func TestLoadAgentID_MissingCert(t *testing.T) {
	dir := t.TempDir()
	_, err := identity.LoadAgentID(dir)
	if !errors.Is(err, identity.ErrNotPresent) {
		t.Fatalf("expected ErrNotPresent, got: %v", err)
	}
}

func TestLoadAgentID_NonNumericCN(t *testing.T) {
	dir := t.TempDir()
	writeCertWithCN(t, dir, "not-a-number")

	_, err := identity.LoadAgentID(dir)
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "strconv.ParseUint") {
		t.Fatalf("expected strconv.ParseUint in error, got: %v", err)
	}
}

func TestLoadAgentID_ZeroCN(t *testing.T) {
	dir := t.TempDir()
	writeCertWithCN(t, dir, "0")

	_, err := identity.LoadAgentID(dir)
	if err == nil {
		t.Fatalf("expected error for CN=0, got nil")
	}
	if !strings.Contains(err.Error(), "is 0") {
		t.Fatalf("expected 'is 0' in error, got: %v", err)
	}
}
