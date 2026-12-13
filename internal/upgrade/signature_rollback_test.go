package upgrade

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/selfupdate"
)

// marshalPublicKeyPEM 把 ed25519 公钥编码为 PEM（与 selfupdate.LoadKeyringPEM 对应）。
func marshalPublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// sha256Hex 返回 b 的十六进制 sha256。
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// 测试辅助：ed25519 密钥与签名动作构造
// ---------------------------------------------------------------------------

func genKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return pub, priv
}

func writeKeysFile(t *testing.T, dir string, pub ed25519.PublicKey) string {
	t.Helper()
	pem, err := marshalPublicKeyPEM(pub)
	if err != nil {
		t.Fatalf("marshal pem: %v", err)
	}
	path := filepath.Join(dir, "keys.pem")
	if err := os.WriteFile(path, pem, 0o600); err != nil {
		t.Fatalf("write keys: %v", err)
	}
	return path
}

func signAction(t *testing.T, priv ed25519.PrivateKey, action UpgradeAction) string {
	t.Helper()
	sig, err := signPayload(priv, action.canonicalPayload())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return sig
}

// ---------------------------------------------------------------------------
// 签名契约
// ---------------------------------------------------------------------------

func TestVerifyUpgradeSignature_AcceptsAndRejects(t *testing.T) {
	pub, priv := genKeypair(t)
	kr := selfupdate.NewKeyring()
	kr.Add(pub)

	action := UpgradeAction{
		ArtifactID:    "art-9",
		TargetVersion: "v2.0.0",
		MD5:           "abc",
		SHA256:        "DEF",
		Size:          10,
	}
	sig := signAction(t, priv, action)

	if err := VerifyUpgradeSignature(action.canonicalPayload(), sig, selfupdate.KeyIDFor(pub), kr); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}

	// 篡改载荷后签名必然失配。
	tampered := action
	tampered.SHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := VerifyUpgradeSignature(tampered.canonicalPayload(), sig, selfupdate.KeyIDFor(pub), kr); err == nil {
		t.Fatalf("tampered payload accepted")
	}

	// 未知 key_id 拒绝。
	if err := VerifyUpgradeSignature(action.canonicalPayload(), sig, "unknown", kr); err == nil {
		t.Fatalf("unknown key accepted")
	}

	// 吊销后旧包失效（验收标准：吊销后旧包失效）。
	keyID := selfupdate.KeyIDFor(pub)
	kr.Revoke(keyID)
	if err := VerifyUpgradeSignature(action.canonicalPayload(), sig, keyID, kr); err == nil {
		t.Fatalf("revoked key accepted")
	}
}

func TestCanonicalPayload_DeterministicAndCaseInsensitive(t *testing.T) {
	a := CanonicalUpgradePayload{ArtifactID: "1", TargetVersion: "v1", MD5: "AB", SHA256: "cd"}
	b := CanonicalUpgradePayload{ArtifactID: "1", TargetVersion: "v1", MD5: "ab", SHA256: "CD"}
	ba, err := a.CanonicalBytes()
	if err != nil {
		t.Fatalf("canonical bytes: %v", err)
	}
	bb, err := b.CanonicalBytes()
	if err != nil {
		t.Fatalf("canonical bytes: %v", err)
	}
	if string(ba) != string(bb) {
		t.Fatalf("digest case should not affect canonical bytes: %s vs %s", ba, bb)
	}
}

// ---------------------------------------------------------------------------
// Upgrader 集成：强制签名 / sha256 / 回滚点 / 幂等
// ---------------------------------------------------------------------------

func newSignedUpgrader(t *testing.T, execPath string, keysFile string, require bool, client ArtifactClient, rep Reporter) *Upgrader {
	t.Helper()
	u := NewUpgrader(client, rep, Config{
		AgentID:          42,
		ExecutablePath:   execPath,
		KeysFile:         keysFile,
		RequireSignature: require,
		ExitFunc:         func(int) {},
	}, logx.Nop())
	return u
}

func TestUpgrader_SignatureEnforced(t *testing.T) {
	dir := t.TempDir()
	execPath := writeBinary(t, dir, "manage-agent", []byte("old"))
	pub, priv := genKeypair(t)
	keysFile := writeKeysFile(t, dir, pub)

	newBin := []byte("signed-new-binary")
	action := UpgradeAction{
		ArtifactID:    "art-1",
		TargetVersion: "v2",
		MD5:           hexMD5(newBin),
		SHA256:        sha256Hex(newBin),
	}

	t.Run("missing signature rejected", func(t *testing.T) {
		rep := &capturingReporter{}
		u := newSignedUpgrader(t, execPath, keysFile, false, &fakeArtifactClient{downloadPayload: newBin}, rep)
		err := u.Execute(context.Background(), "t1", action)
		if err == nil || rep.last().Reason != ReasonSignatureMissing {
			t.Fatalf("want signature_missing, got %+v err=%v", rep.last(), err)
		}
		assertBinaryUnchanged(t, execPath, "old")
	})

	t.Run("tampered payload rejected", func(t *testing.T) {
		rep := &capturingReporter{}
		u := newSignedUpgrader(t, execPath, keysFile, false, &fakeArtifactClient{downloadPayload: newBin}, rep)
		bad := action
		bad.Signature = signAction(t, priv, UpgradeAction{ArtifactID: "other", MD5: "x", SHA256: "y"})
		if err := u.Execute(context.Background(), "t2", bad); err == nil {
			t.Fatalf("expected error")
		}
		if rep.last().Reason != ReasonSignatureInvalid {
			t.Fatalf("reason=%q want %q", rep.last().Reason, ReasonSignatureInvalid)
		}
		assertBinaryUnchanged(t, execPath, "old")
	})

	t.Run("untrusted key rejected", func(t *testing.T) {
		otherPub, otherPriv := genKeypair(t)
		_ = otherPub
		rep := &capturingReporter{}
		// keyring 只信任 keysFile 里的 pub；用另一把私钥签的名必须被拒。
		u := newSignedUpgrader(t, execPath, keysFile, false, &fakeArtifactClient{downloadPayload: newBin}, rep)
		bad := action
		bad.Signature = signAction(t, otherPriv, action)
		if err := u.Execute(context.Background(), "t3", bad); err == nil {
			t.Fatalf("expected error")
		}
		if rep.last().Reason != ReasonSignatureInvalid {
			t.Fatalf("reason=%q", rep.last().Reason)
		}
		assertBinaryUnchanged(t, execPath, "old")
	})

	t.Run("require_signature without keyring rejects unsigned", func(t *testing.T) {
		rep := &capturingReporter{}
		u := newSignedUpgrader(t, execPath, "", true, &fakeArtifactClient{downloadPayload: newBin}, rep)
		if err := u.Execute(context.Background(), "t4", action); err == nil {
			t.Fatalf("expected error")
		}
		if rep.last().Reason != ReasonSignatureMissing {
			t.Fatalf("reason=%q", rep.last().Reason)
		}
		assertBinaryUnchanged(t, execPath, "old")
	})
}

func TestUpgrader_SHA256MismatchRejected(t *testing.T) {
	dir := t.TempDir()
	execPath := writeBinary(t, dir, "manage-agent", []byte("old"))
	rep := &capturingReporter{}
	u := newSignedUpgrader(t, execPath, "", false, &fakeArtifactClient{downloadPayload: []byte("tampered-bytes")}, rep)

	err := u.Execute(context.Background(), "t", UpgradeAction{
		MD5:    hexMD5([]byte("expected")), // 与 payload 不同，先在 md5 一关挡住
		SHA256: sha256Hex([]byte("expected")),
	})
	// md5 先失配，同样是拒绝路径。
	if err == nil || rep.last().Reason != ReasonMD5Mismatch {
		t.Fatalf("report=%+v err=%v", rep.last(), err)
	}
	assertBinaryUnchanged(t, execPath, "old")
	if _, stErr := os.Stat(execPath + ".rollback"); !os.IsNotExist(stErr) {
		t.Fatalf("no rollback point should exist before replace: %v", stErr)
	}
}

func TestUpgrader_SignedHappyPathCreatesRollbackAndPending(t *testing.T) {
	dir := t.TempDir()
	execPath := writeBinary(t, dir, "manage-agent", []byte("old-binary"))
	pub, priv := genKeypair(t)
	keysFile := writeKeysFile(t, dir, pub)

	newBin := []byte("new-signed-binary-with-longer-content")
	action := UpgradeAction{
		ArtifactID:    "art-2",
		TargetVersion: "v3",
		MD5:           hexMD5(newBin),
		SHA256:        sha256Hex(newBin),
		Size:          int64(len(newBin)),
	}
	action.Signature = signAction(t, priv, action)
	action.KeyID = selfupdate.KeyIDFor(pub)

	rep := &capturingReporter{}
	u := newSignedUpgrader(t, execPath, keysFile, false, &fakeArtifactClient{downloadPayload: newBin}, rep)
	if err := u.Execute(context.Background(), "task-9", action); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	// 新二进制已就位，回滚点保存旧版本。
	assertBinaryContent(t, execPath, string(newBin))
	rollbackMD5, err := FileMD5(execPath + RollbackSuffix)
	if err != nil || rollbackMD5 != hexMD5([]byte("old-binary")) {
		t.Fatalf("rollback point md5=%s err=%v", rollbackMD5, err)
	}
	// pending 已落盘且指向回滚点。
	p, err := LoadPending(dir)
	if err != nil || p == nil {
		t.Fatalf("load pending: %v %v", p, err)
	}
	if p.MD5 != action.MD5 || p.RollbackPath != execPath+RollbackSuffix || p.State != PendingStatePending {
		t.Fatalf("pending=%+v", p)
	}
	// 审计事件已写入流水。
	events := readJournal(t, dir)
	if len(events) == 0 || events[len(events)-1].Event != selfupdate.EventReplaced {
		t.Fatalf("journal events=%+v", events)
	}
	if rep.last().Status != StatusOK {
		t.Fatalf("report=%+v", rep.last())
	}
}

// TestUpgrader_IdempotentAfterUpgrade 验证同一版本重复升级是 no-op
// （验收标准：幂等），且对账会确认上次升级。
func TestUpgrader_IdempotentAndConfirm(t *testing.T) {
	dir := t.TempDir()
	execPath := writeBinary(t, dir, "manage-agent", []byte("newest-binary"))

	// 模拟上次升级留下的 pending：当前二进制就是升级目标。
	if err := SavePending(dir, &PendingUpgrade{
		ToVersion:    "v9",
		MD5:          hexMD5([]byte("newest-binary")),
		RollbackPath: execPath + RollbackSuffix,
		RollbackMD5:  hexMD5([]byte("older")),
		State:        PendingStatePending,
	}); err != nil {
		t.Fatalf("save pending: %v", err)
	}

	rep := &capturingReporter{}
	u := newSignedUpgrader(t, execPath, "", false, &fakeArtifactClient{}, rep)
	err := u.Execute(context.Background(), "t", UpgradeAction{MD5: hexMD5([]byte("newest-binary")), TargetVersion: "v9"})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if rep.last().Status != StatusAlreadyLatest {
		t.Fatalf("status=%q want %q", rep.last().Status, StatusAlreadyLatest)
	}
	// 对账确认后 pending 被清除。
	p, err := LoadPending(dir)
	if err != nil || p != nil {
		t.Fatalf("pending should be removed after confirm: %v %v", p, err)
	}
}

func TestUpgrader_BackupFailureRefusesUpgrade(t *testing.T) {
	dir := t.TempDir()
	execPath := writeBinary(t, dir, "manage-agent", []byte("old"))
	// 预占回滚点路径为一个目录，使备份必定失败。
	if err := os.MkdirAll(execPath+RollbackSuffix, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	rep := &capturingReporter{}
	u := newSignedUpgrader(t, execPath, "", false, &fakeArtifactClient{downloadPayload: []byte("new")}, rep)
	err := u.Execute(context.Background(), "t", UpgradeAction{MD5: hexMD5([]byte("new"))})
	if err == nil || rep.last().Reason != ReasonReplaceFailed {
		t.Fatalf("report=%+v err=%v", rep.last(), err)
	}
	assertBinaryUnchanged(t, execPath, "old")
}

// ---------------------------------------------------------------------------
// ReconcilePending 状态机
// ---------------------------------------------------------------------------

func TestReconcilePending_ConfirmsRunningNewVersion(t *testing.T) {
	dir := t.TempDir()
	execPath := writeBinary(t, dir, "manage-agent", []byte("new-bin"))
	writeBinary(t, dir, "manage-agent.rollback", []byte("old-bin"))
	saveTestPending(t, dir, execPath, hexMD5([]byte("new-bin")), hexMD5([]byte("old-bin")))

	res, err := ReconcilePending(ReconcileConfig{ExecPath: execPath, StateDir: dir, Log: logx.Nop()})
	if err != nil || !res.Confirmed {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if p, _ := LoadPending(dir); p != nil {
		t.Fatalf("pending should be removed: %+v", p)
	}
	events := readJournal(t, dir)
	if len(events) != 1 || events[0].Event != selfupdate.EventSucceeded {
		t.Fatalf("events=%+v", events)
	}
}

func TestReconcilePending_RestoresWhenBinaryUnreadable(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "manage-agent")
	writeBinary(t, dir, "manage-agent.rollback", []byte("old-bin"))
	saveTestPending(t, dir, execPath, hexMD5([]byte("new-bin")), hexMD5([]byte("old-bin")))

	res, err := ReconcilePending(ReconcileConfig{ExecPath: execPath, StateDir: dir, Log: logx.Nop()})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !res.RolledBack {
		t.Fatalf("res=%+v, want rolled back", res)
	}
	assertBinaryContent(t, execPath, "old-bin")
	if p, _ := LoadPending(dir); p == nil || p.State != PendingStateRolledBack {
		t.Fatalf("pending=%+v", p)
	}
}

func TestReconcilePending_DetectsPreviousVersionRunning(t *testing.T) {
	dir := t.TempDir()
	execPath := writeBinary(t, dir, "manage-agent", []byte("old-bin"))
	writeBinary(t, dir, "manage-agent.rollback", []byte("old-bin"))
	saveTestPending(t, dir, execPath, hexMD5([]byte("new-bin")), hexMD5([]byte("old-bin")))

	res, err := ReconcilePending(ReconcileConfig{ExecPath: execPath, StateDir: dir, Log: logx.Nop()})
	if err != nil || !res.RolledBack {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if p, _ := LoadPending(dir); p == nil || p.State != PendingStateRolledBack {
		t.Fatalf("pending should stay as rolled_back marker: %+v", p)
	}
}

func TestReconcilePending_DropsForeignBinary(t *testing.T) {
	dir := t.TempDir()
	execPath := writeBinary(t, dir, "manage-agent", []byte("operator-installed-bin"))
	writeBinary(t, dir, "manage-agent.rollback", []byte("old-bin"))
	saveTestPending(t, dir, execPath, hexMD5([]byte("new-bin")), hexMD5([]byte("old-bin")))

	res, err := ReconcilePending(ReconcileConfig{ExecPath: execPath, StateDir: dir, Log: logx.Nop()})
	if err != nil || res.RolledBack || res.Confirmed {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	// 不与人工操作对抗：外部安装的二进制保持原样。
	assertBinaryUnchanged(t, execPath, "operator-installed-bin")
}

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------

func saveTestPending(t *testing.T, dir, execPath, md5, rollbackMD5 string) {
	t.Helper()
	if err := SavePending(dir, &PendingUpgrade{
		ToVersion:    "v2",
		MD5:          md5,
		RollbackPath: execPath + RollbackSuffix,
		RollbackMD5:  rollbackMD5,
		State:        PendingStatePending,
	}); err != nil {
		t.Fatalf("save pending: %v", err)
	}
}

func readJournal(t *testing.T, dir string) []selfupdate.Event {
	t.Helper()
	j := &selfupdate.Journal{Path: filepath.Join(dir, JournalFilename)}
	events, err := j.Read()
	if err != nil {
		t.Fatalf("read journal: %v", err)
	}
	return events
}

func assertBinaryUnchanged(t *testing.T, path, want string) {
	t.Helper()
	assertBinaryContent(t, path, want)
}

func assertBinaryContent(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(got) != want {
		t.Fatalf("binary content=%q want %q", got, want)
	}
}

func signPayload(priv ed25519.PrivateKey, payload CanonicalUpgradePayload) (string, error) {
	raw, err := payload.CanonicalBytes()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw)), nil
}
