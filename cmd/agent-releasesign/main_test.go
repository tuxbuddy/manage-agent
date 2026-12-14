package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/selfupdate"
)

// writeKeyPair 生成 ed25519 密钥对并落盘（PKCS8 PEM），返回私钥路径。
func writeKeyPair(t *testing.T, dir string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "release.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestSignManifestRoundTrip 是契约锁定测试：
// 用本工具签名 → 用 agent 验签代码（ParseManifest + Validate +
// VerifyReleaseSignature）验证 —— 两侧共用 internal/selfupdate 的同一份实现。
func TestSignManifestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("fake-agent-binary-content")
	bin := filepath.Join(dir, "manage-agent")
	if err := os.WriteFile(bin, payload, 0o755); err != nil {
		t.Fatal(err)
	}
	keyPath := writeKeyPair(t, dir)

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	manifestJSON, pubPEM, err := signManifest(options{
		binary: bin, version: "0.3.0", os: "linux", arch: "arm64",
		// https：本 PR 基于 main（validateReleaseURL 只认 https），且 https 在 #45 放行 http 后依然合法。
		url: "https://10.0.0.1:18080/api/v1/agent-releases/artifacts/abc",
		key: keyPath, channel: "stable", notes: "rc1",
		now: now,
	})
	if err != nil {
		t.Fatalf("signManifest: %v", err)
	}

	// 1) agent 侧解析 + 结构校验。
	m, err := selfupdate.ParseManifest(manifestJSON)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if m.Schema != selfupdate.ManifestSchema || m.Channel != "stable" || len(m.Releases) != 1 {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	rel := m.Releases[0]
	if err := rel.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	// 2) 摘要与实际字节一致。
	sum := sha256.Sum256(payload)
	if rel.SHA256 != hex.EncodeToString(sum[:]) || rel.Size != int64(len(payload)) {
		t.Fatalf("sha256/size mismatch: %s/%d", rel.SHA256, rel.Size)
	}

	// 3) agent 验签口径：导出的公钥必须验过这条签名。
	kr, err := selfupdate.LoadKeyringPEM(pubPEM)
	if err != nil {
		t.Fatalf("LoadKeyringPEM: %v", err)
	}
	if err := selfupdate.VerifyReleaseSignature(rel, kr); err != nil {
		t.Fatalf("agent-side verify: %v", err)
	}

	// 4) key_id 必须是该公钥的指纹（agent 按它查 keyring）。
	pub, _ := pem.Decode(pubPEM)
	parsed, err := x509.ParsePKIXPublicKey(pub.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if got := selfupdate.KeyIDFor(parsed.(ed25519.PublicKey)); got != rel.KeyID {
		t.Fatalf("key_id = %s, want %s", rel.KeyID, got)
	}

	// 5) 篡改任一字段后验签必须失败（防「签名套在别的内容上」）。
	tampered := rel
	tampered.Version = "9.9.9"
	if err := selfupdate.VerifyReleaseSignature(tampered, kr); err == nil {
		t.Fatal("tampered release must fail verification")
	}
}

// TestRunCLI 覆盖命令行面：必备参数校验、-out / -pubkey-out 落盘。
func TestRunCLI(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "manage-agent")
	if err := os.WriteFile(bin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	keyPath := writeKeyPair(t, dir)
	outPath := filepath.Join(dir, "manifest.json")
	pubPath := filepath.Join(dir, "release-keys.pem")

	err := run([]string{
		"-binary", bin, "-version", "0.3.0",
		"-os", "linux", "-arch", "arm64",
		"-url", "https://dl.example.com/a",
		"-key", keyPath,
		"-out", outPath, "-pubkey-out", pubPath,
	}, io_Discard{}, io_Discard{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var probe map[string]any
	if err := json.Unmarshal(raw, &probe); err != nil {
		t.Fatalf("manifest not JSON: %v", err)
	}
	if probe["schema"] != selfupdate.ManifestSchema {
		t.Fatalf("schema = %v", probe["schema"])
	}
	pubRaw, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pubRaw), "PUBLIC KEY") {
		t.Fatalf("pubkey output looks wrong: %q", pubRaw[:40])
	}

	// 缺必填参数报错。
	if err := run([]string{"-binary", bin}, io_Discard{}, io_Discard{}); err == nil {
		t.Fatal("missing required flags must fail")
	}
	// 非 ed25519 私钥拒绝。
	badKey := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badKey, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-binary", bin, "-version", "1.0.0", "-url", "https://x/y",
		"-key", badKey}, io_Discard{}, io_Discard{}); err == nil {
		t.Fatal("bad key must fail")
	}

	// stdout 输出模式（-out 缺省 "-"）。
	var buf bytes.Buffer
	if err := run([]string{"-binary", bin, "-version", "1.0.0", "-os", runtime.GOOS,
		"-arch", runtime.GOARCH, "-url", "https://dl.example.com/b", "-key", keyPath},
		&buf, io_Discard{}); err != nil {
		t.Fatalf("stdout mode: %v", err)
	}
	if !strings.Contains(buf.String(), ManifestSchemaLiteral) {
		t.Fatalf("stdout manifest missing schema: %s", buf.String()[:60])
	}
}

// ManifestSchemaLiteral 供断言使用（避免在断言里重复魔数字符串拼写错误）。
const ManifestSchemaLiteral = "agent-release-manifest/v1"

// io_Discard 是 io.Discard 的局部别名，避免测试里再引一次 io。
type io_Discard struct{}

func (io_Discard) Write(p []byte) (int, error) { return len(p), nil }
