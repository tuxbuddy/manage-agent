package selfupdate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// VerifySHA256File 校验文件摘要。
//
// expected 为空一律报错：期望值为空意味着「不校验」，而这正是旧通道
// internal/httpreport/ops_exec.go 里 verifySHA256 的行为（空值直接放行），
// 本包明确不复刻它 —— 校验可绕过的升级通道没有存在价值。
func VerifySHA256File(path, expected string) error {
	expected = strings.ToLower(strings.TrimSpace(expected))
	if expected == "" {
		return errors.New("sha256 expected value is required")
	}
	if len(expected) != 64 {
		return fmt.Errorf("sha256 expected value must be 64 hex chars, got %d", len(expected))
	}
	if _, err := hex.DecodeString(expected); err != nil {
		return fmt.Errorf("sha256 expected value is not hex: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != expected {
		return fmt.Errorf("sha256 mismatch: got %s want %s", got, expected)
	}
	return nil
}

// SignRelease 对条目签名，返回 base64 分离签名（发布方与测试用）。
func SignRelease(r Release, priv ed25519.PrivateKey) (string, error) {
	payload, err := r.CanonicalBytes()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload)), nil
}

// VerifyReleaseSignature 校验条目签名。
//
// key_id 未知或已吊销 → 拒绝；签名与条目内容不匹配 → 拒绝。
func VerifyReleaseSignature(r Release, kr *Keyring) error {
	if kr == nil {
		return errors.New("keyring is required to verify release signature")
	}
	pub, ok := kr.Lookup(r.KeyID)
	if !ok {
		return fmt.Errorf("release key %q is not trusted (unknown or revoked)", r.KeyID)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(r.Signature))
	if err != nil {
		return fmt.Errorf("release signature is not base64: %w", err)
	}
	payload, err := r.CanonicalBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, sig) {
		return errors.New("release signature is invalid")
	}
	return nil
}

// VerifyBinaryShape 检查制品形态：ELF 魔数 + 64 位 + 架构匹配 + 大小匹配。
//
// 这一关挡住「把脚本或别架构的二进制换上去」这类不靠摘要就能识别的投毒。
func VerifyBinaryShape(path, arch string, size int64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	hdr := make([]byte, 64)
	n, err := io.ReadFull(f, hdr)
	if err != nil && n < 20 {
		return fmt.Errorf("read binary header: %w", err)
	}
	if !bytes.Equal(hdr[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return errors.New("binary is not an ELF file")
	}
	if hdr[4] != 2 {
		return errors.New("binary is not a 64-bit ELF")
	}
	want, ok := elfMachine(arch)
	if !ok {
		return fmt.Errorf("unsupported arch %q", arch)
	}
	machine := binary.LittleEndian.Uint16(hdr[18:20])
	if machine != want {
		return fmt.Errorf("binary arch mismatch: e_machine=%d want %d", machine, want)
	}
	if size > 0 {
		st, statErr := f.Stat()
		if statErr != nil {
			return statErr
		}
		if st.Size() != size {
			return fmt.Errorf("binary size mismatch: got %d want %d", st.Size(), size)
		}
	}
	return nil
}

// elfMachine 返回目标架构的 ELF e_machine 值。
func elfMachine(arch string) (uint16, bool) {
	switch arch {
	case "amd64":
		return 62, true
	case "arm64":
		return 183, true
	default:
		return 0, false
	}
}
