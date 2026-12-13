package selfupdate

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVerifySHA256File(t *testing.T) {
	dir := t.TempDir()
	data := []byte("hello selfupdate")
	p := writeFile(t, dir, "bin", data)
	sum := sha256.Sum256(data)
	good := hex.EncodeToString(sum[:])

	if err := VerifySHA256File(p, good); err != nil {
		t.Fatalf("expected ok, got %v", err)
	}
	if err := VerifySHA256File(p, strings.ToUpper(good)); err != nil {
		t.Fatalf("expected uppercase hex accepted, got %v", err)
	}
	if err := VerifySHA256File(p, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected mismatch error")
	}
	// 空期望值必须被拒绝（旧通道在这里直接放行）。
	if err := VerifySHA256File(p, ""); err == nil {
		t.Fatal("expected empty expected value to be rejected")
	}
	if err := VerifySHA256File(p, "   "); err == nil {
		t.Fatal("expected blank expected value to be rejected")
	}
	if err := VerifySHA256File(p, "abc"); err == nil {
		t.Fatal("expected short expected value to be rejected")
	}
}

func TestVerifyReleaseSignature(t *testing.T) {
	pub, priv := mustKeyPair(t)
	kr := NewKeyring()
	keyID := kr.Add(pub)

	r := testRelease("0.3.0")
	r.KeyID = keyID
	sig, err := SignRelease(r, priv)
	if err != nil {
		t.Fatal(err)
	}
	r.Signature = sig
	if err := VerifyReleaseSignature(r, kr); err != nil {
		t.Fatalf("expected valid signature, got %v", err)
	}

	// 篡改条目内容（版本）后签名不再匹配。
	tampered := r
	tampered.Version = "0.9.9"
	if err := VerifyReleaseSignature(tampered, kr); err == nil {
		t.Fatal("expected tampered release to be rejected")
	}

	// 未知 key_id。
	unknown := r
	unknown.KeyID = "0000000000000000"
	if err := VerifyReleaseSignature(unknown, kr); err == nil {
		t.Fatal("expected unknown key to be rejected")
	}

	// 已吊销 key。
	kr.Revoke(keyID)
	if err := VerifyReleaseSignature(r, kr); err == nil {
		t.Fatal("expected revoked key to be rejected")
	}
}

func TestVerifyBinaryShape(t *testing.T) {
	dir := t.TempDir()
	elf := func(machine uint16, size int) []byte {
		buf := make([]byte, size)
		copy(buf, []byte{0x7f, 'E', 'L', 'F'})
		buf[4] = 2
		binary.LittleEndian.PutUint16(buf[18:20], machine)
		return buf
	}

	p := writeFile(t, dir, "arm64bin", elf(183, 128))
	if err := VerifyBinaryShape(p, "arm64", 128); err != nil {
		t.Fatalf("expected arm64 binary ok, got %v", err)
	}
	if err := VerifyBinaryShape(p, "amd64", 128); err == nil {
		t.Fatal("expected arch mismatch to be rejected")
	}
	if err := VerifyBinaryShape(p, "arm64", 129); err == nil {
		t.Fatal("expected size mismatch to be rejected")
	}

	script := writeFile(t, dir, "script", []byte("#!/bin/sh\necho hi\n"))
	if err := VerifyBinaryShape(script, "arm64", 0); err == nil {
		t.Fatal("expected non-ELF to be rejected")
	}

	if err := VerifyBinaryShape(script, "riscv64", 0); err == nil {
		t.Fatal("expected unsupported arch to be rejected")
	}
}
