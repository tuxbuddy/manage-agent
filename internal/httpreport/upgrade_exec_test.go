package httpreport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/selfupdate"
	"github.com/tuxbuddy/manage-agent/internal/upgrade"
)

// genEd25519 生成测试密钥对。
func genEd25519(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return pub, priv
}

// writeKeysPEM 落盘公钥 PEM（selfupdate.LoadKeyringPEM 形态）。
func writeKeysPEM(t *testing.T, dir string, pub ed25519.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal pkix: %v", err)
	}
	path := filepath.Join(dir, "upgrade-keys.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write keys: %v", err)
	}
	return path
}

// signUpgradePayload 按节点契约（upgrade.CanonicalUpgradePayload）签名。
func signUpgradePayload(t *testing.T, priv ed25519.PrivateKey, artifactID uint64, version, sha string) string {
	t.Helper()
	raw, err := upgrade.CanonicalUpgradePayload{
		ArtifactID:    strconv.FormatUint(artifactID, 10),
		TargetVersion: version,
		SHA256:        sha,
	}.CanonicalBytes()
	if err != nil {
		t.Fatalf("canonical bytes: %v", err)
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))
}

func sha256sum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func upgradeTask(payload upgradePayload) OpsTask {
	return taskFor("upgrade", payload)
}

// artifactServer 起一个本地 HTTP 服务返回固定字节，模拟控制面物料仓库。
func artifactServer(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestUpgradeChain_RejectsUnsignedWhenKeyringConfigured 验收：签名校验
// 在 agent 侧强制执行；无签名任务被拒绝且节点二进制不变。
func TestUpgradeChain_RejectsUnsignedWhenKeyringConfigured(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "manage-agent")
	if err := os.WriteFile(current, []byte("current-binary"), 0o755); err != nil {
		t.Fatalf("write current: %v", err)
	}
	pub, _ := genEd25519(t)
	cfg := config.ControlPlaneConfig{
		AllowUpgrade:    true,
		UpgradeKeysFile: writeKeysPEM(t, dir, pub),
	}
	newBin := []byte("evil-binary")
	payload := upgradePayload{
		ArtifactID: 0, Version: "v-poisoned",
		SHA256: sha256sum(newBin),
		URL:    artifactServer(t, newBin).URL,
	}
	report, restart := runUpgradeChain(context.Background(), cfg, current, dir,
		upgradeTask(payload), payload, nil, 0, logx.Nop())
	if report.Status != "failed" || restart {
		t.Fatalf("report=%+v restart=%v", report, restart)
	}
	if !strings.Contains(report.Message, "signature") {
		t.Fatalf("message=%q", report.Message)
	}
	assertFileContent(t, current, "current-binary")
}

// TestUpgradeChain_RejectsTamperedArtifact 验收：篡改后的升级包被拒绝
// （sha256 与签名原文均对不上），节点版本不变，有审计记录。
func TestUpgradeChain_RejectsTamperedArtifact(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "manage-agent")
	if err := os.WriteFile(current, []byte("current-binary"), 0o755); err != nil {
		t.Fatalf("write current: %v", err)
	}
	pub, priv := genEd25519(t)
	cfg := config.ControlPlaneConfig{AllowUpgrade: true, UpgradeKeysFile: writeKeysPEM(t, dir, pub)}
	truthBin := []byte("genuine-new-binary")
	// 物料仓库被投毒：返回的字节与任务声明的 sha256/签名不一致。
	poison := []byte("poisoned-binary")
	payload := upgradePayload{
		ArtifactID: 0, Version: "v2",
		SHA256:    sha256sum(truthBin),
		Signature: signUpgradePayload(t, priv, 0, "v2", sha256sum(truthBin)),
		KeyID:     selfupdate.KeyIDFor(pub),
		URL:       artifactServer(t, poison).URL,
	}
	report, _ := runUpgradeChain(context.Background(), cfg, current, dir,
		upgradeTask(payload), payload, nil, 0, logx.Nop())
	if report.Status != "failed" || !strings.Contains(report.Message, "sha256") {
		t.Fatalf("report=%+v", report)
	}
	assertFileContent(t, current, "current-binary")
}

// TestUpgradeChain_HappyPathCreatesRollbackPoint 验收：升级成功后存在
// 回滚点与 pending 记录，进程重启后对账确认。
func TestUpgradeChain_HappyPathCreatesRollbackPoint(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "manage-agent")
	if err := os.WriteFile(current, []byte("current-binary"), 0o755); err != nil {
		t.Fatalf("write current: %v", err)
	}
	pub, priv := genEd25519(t)
	cfg := config.ControlPlaneConfig{AllowUpgrade: true, UpgradeKeysFile: writeKeysPEM(t, dir, pub)}
	newBin := []byte("genuine-new-binary")
	payload := upgradePayload{
		ArtifactID: 0, Version: "v2",
		SHA256:    sha256sum(newBin),
		Signature: signUpgradePayload(t, priv, 0, "v2", sha256sum(newBin)),
		KeyID:     selfupdate.KeyIDFor(pub),
		URL:       artifactServer(t, newBin).URL,
	}
	report, restart := runUpgradeChain(context.Background(), cfg, current, dir,
		upgradeTask(payload), payload, nil, 0, logx.Nop())
	if report.Status != "success" || !restart {
		t.Fatalf("report=%+v restart=%v", report, restart)
	}
	assertFileContent(t, current, "genuine-new-binary")
	if _, err := os.Stat(current + upgrade.RollbackSuffix); err != nil {
		t.Fatalf("rollback point missing: %v", err)
	}
	assertFileContent(t, current+upgrade.RollbackSuffix, "current-binary")
	// pending 记录存在且指向回滚点。
	p, err := upgrade.LoadPending(filepath.Join(dir, "upgrade"))
	if err != nil || p == nil || p.SHA256 != sha256sum(newBin) || p.RollbackPath != current+upgrade.RollbackSuffix {
		t.Fatalf("pending=%+v err=%v", p, err)
	}
	// 审计事件已落流水。
	j := &selfupdate.Journal{Path: filepath.Join(dir, "upgrade", upgrade.JournalFilename)}
	events, err := j.Read()
	if err != nil || len(events) != 1 || events[0].Event != selfupdate.EventReplaced {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	// 幂等：同一版本重复下发是 no-op（already_latest，不再替换）。
	report, restart = runUpgradeChain(context.Background(), cfg, current, dir,
		upgradeTask(payload), payload, nil, 0, logx.Nop())
	if report.Status != "success" || restart {
		t.Fatalf("idempotent report=%+v restart=%v", report, restart)
	}
	var result map[string]any
	if err := json.Unmarshal(report.Result, &result); err != nil || result["already_latest"] != true {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	// 进程重启后的对账：当前二进制 == pending 目标 → 确认升级。
	res, err := upgrade.ReconcilePending(upgrade.ReconcileConfig{ExecPath: current, StateDir: filepath.Join(dir, "upgrade"), Log: logx.Nop()})
	if err != nil || !res.Confirmed {
		t.Fatalf("reconcile res=%+v err=%v", res, err)
	}
	if p, _ := upgrade.LoadPending(filepath.Join(dir, "upgrade")); p != nil {
		t.Fatalf("pending should be removed after confirm")
	}
}

// TestUpgradeChain_ReplacesSha256Required 验收：sha256 缺失的升级任务
// 直接拒绝（fail closed），不再复刻「空值放行」的旧行为。
func TestUpgradeChain_Sha256Required(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "manage-agent")
	if err := os.WriteFile(current, []byte("current-binary"), 0o755); err != nil {
		t.Fatalf("write current: %v", err)
	}
	cfg := config.ControlPlaneConfig{AllowUpgrade: true}
	payload := upgradePayload{ArtifactID: 0, Version: "v1", URL: "https://example.invalid/x.bin"}
	report, _ := runUpgradeChain(context.Background(), cfg, current, dir,
		upgradeTask(payload), payload, nil, 0, logx.Nop())
	if report.Status != "failed" || !strings.Contains(report.Message, "sha256") {
		t.Fatalf("report=%+v", report)
	}
	assertFileContent(t, current, "current-binary")
}

// TestUpgradeChain_RequireSignatureWithoutKeys 验收：未配置公钥但
// upgrade_require_signature=true 时，无签名任务同样被拒绝。
func TestUpgradeChain_RequireSignatureWithoutKeys(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "manage-agent")
	if err := os.WriteFile(current, []byte("current-binary"), 0o755); err != nil {
		t.Fatalf("write current: %v", err)
	}
	cfg := config.ControlPlaneConfig{AllowUpgrade: true, UpgradeRequireSignature: true}
	payload := upgradePayload{
		ArtifactID: 0, Version: "v1", SHA256: sha256sum([]byte("x")),
		URL: artifactServer(t, []byte("x")).URL,
	}
	report, _ := runUpgradeChain(context.Background(), cfg, current, dir,
		upgradeTask(payload), payload, nil, 0, logx.Nop())
	if report.Status != "failed" || !strings.Contains(report.Message, "signature") {
		t.Fatalf("report=%+v", report)
	}
}

// TestUpgradeChain_RevokedKeyRejected 验收：公钥吊销后旧包失效。
func TestUpgradeChain_RevokedKeyRejected(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "manage-agent")
	if err := os.WriteFile(current, []byte("current-binary"), 0o755); err != nil {
		t.Fatalf("write current: %v", err)
	}
	pub, priv := genEd25519(t)
	keysPath := writeKeysPEM(t, dir, pub)
	revokedPath := filepath.Join(dir, "revoked.txt")
	keyID := selfupdate.KeyIDFor(pub)
	if err := os.WriteFile(revokedPath, []byte(fmt.Sprintf("# revoked after rotation\n%s\n", keyID)), 0o600); err != nil {
		t.Fatalf("write revoked: %v", err)
	}
	newBin := []byte("signed-by-revoked-key")
	cfg := config.ControlPlaneConfig{
		AllowUpgrade:           true,
		UpgradeKeysFile:        keysPath,
		UpgradeRevokedKeysFile: revokedPath,
	}
	payload := upgradePayload{
		ArtifactID: 0, Version: "v-old",
		SHA256:    sha256sum(newBin),
		Signature: signUpgradePayload(t, priv, 0, "v-old", sha256sum(newBin)),
		KeyID:     keyID,
		URL:       artifactServer(t, newBin).URL,
	}
	report, _ := runUpgradeChain(context.Background(), cfg, current, dir,
		upgradeTask(payload), payload, nil, 0, logx.Nop())
	if report.Status != "failed" || !strings.Contains(report.Message, "revoked") {
		t.Fatalf("report=%+v", report)
	}
	assertFileContent(t, current, "current-binary")
}

func assertFileContent(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(got) != want {
		t.Fatalf("content of %s = %q want %q", path, got, want)
	}
}
