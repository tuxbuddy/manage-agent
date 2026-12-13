package selfupdate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mustKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func publicPEM(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestKeyIDFor_Stable(t *testing.T) {
	pub, _ := mustKeyPair(t)
	id := KeyIDFor(pub)
	if len(id) != 16 {
		t.Fatalf("key id length = %d, want 16", len(id))
	}
	if id != KeyIDFor(pub) {
		t.Fatal("key id is not stable")
	}
}

func TestLoadKeyringPEM(t *testing.T) {
	pub, _ := mustKeyPair(t)
	kr, err := LoadKeyringPEM([]byte(publicPEM(t, pub)))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := kr.Lookup(KeyIDFor(pub)); !ok {
		t.Fatal("expected key to be present")
	}
	if _, err := LoadKeyringPEM([]byte("not a pem")); err == nil {
		t.Fatal("expected error for empty keyring")
	}
}

func TestKeyringRevoke(t *testing.T) {
	pub, _ := mustKeyPair(t)
	kr := NewKeyring()
	id := kr.Add(pub)
	if _, ok := kr.Lookup(id); !ok {
		t.Fatal("expected key present")
	}
	kr.Revoke(id)
	if _, ok := kr.Lookup(id); ok {
		t.Fatal("expected revoked key to be absent")
	}
}

func TestAcceptStatement(t *testing.T) {
	oldPub, oldPriv := mustKeyPair(t)
	newPub, _ := mustKeyPair(t)
	kr := NewKeyring()
	oldID := kr.Add(oldPub)

	st := KeyStatement{KeyID: KeyIDFor(newPub), PublicKeyPEM: publicPEM(t, newPub), SignedBy: oldID}
	unsigned, err := SignStatement(st, oldPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.AcceptStatement(unsigned); err != nil {
		t.Fatalf("accept statement: %v", err)
	}
	if _, ok := kr.Lookup(KeyIDFor(newPub)); !ok {
		t.Fatal("expected new key to be trusted after statement")
	}

	// 由未知 key 签名的引入声明必须被拒绝。
	_, otherPriv := mustKeyPair(t)
	bad := KeyStatement{KeyID: KeyIDFor(newPub), PublicKeyPEM: publicPEM(t, newPub), SignedBy: "deadbeefdeadbeef"}
	bad, err = SignStatement(bad, otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.AcceptStatement(bad); err == nil {
		t.Fatal("expected untrusted signer to be rejected")
	}

	// key_id 与公钥不符必须被拒绝。
	mismatch := KeyStatement{KeyID: "0000000000000000", PublicKeyPEM: publicPEM(t, newPub), SignedBy: oldID}
	mismatch, err = SignStatement(mismatch, oldPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.AcceptStatement(mismatch); err == nil {
		t.Fatal("expected key_id mismatch to be rejected")
	}
}

func TestLoadRevoked(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "revoked")
	if err := os.WriteFile(path, []byte("# comment\n\nkey1\n  key2  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	revoked, err := LoadRevoked(path)
	if err != nil {
		t.Fatal(err)
	}
	if !revoked["key1"] || !revoked["key2"] || revoked["key3"] {
		t.Fatalf("unexpected revoked set: %+v", revoked)
	}
	missing, err := LoadRevoked(filepath.Join(dir, "nope"))
	if err != nil || len(missing) != 0 {
		t.Fatalf("missing file should yield empty set, got %+v err %v", missing, err)
	}
}

func TestKeyringStore_ReloadsOnChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keys.pem")
	pub1, _ := mustKeyPair(t)
	if err := os.WriteFile(path, []byte(publicPEM(t, pub1)), 0o600); err != nil {
		t.Fatal(err)
	}
	store := &KeyringStore{Path: path}
	kr, err := store.Get()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := kr.Lookup(KeyIDFor(pub1)); !ok {
		t.Fatal("expected first key")
	}

	pub2, _ := mustKeyPair(t)
	if err := os.WriteFile(path, []byte(publicPEM(t, pub1)+publicPEM(t, pub2)), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	kr, err = store.Get()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := kr.Lookup(KeyIDFor(pub2)); !ok {
		t.Fatal("expected reloaded keyring to include new key")
	}
}
