package main

import (
	"crypto/md5"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/upgrade"
)

func fileMD5(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := md5.Sum(raw)
	return hex.EncodeToString(sum[:])
}

// writePending 造一条 pending 记录：当前二进制是 oldContent，回滚点也是
// oldContent（即「升级没留存」），pending.MD5 指向 newContent（即升级目标）。
func writePending(t *testing.T, stateDir, execPath string, oldContent, newContent string, state string) *upgrade.PendingUpgrade {
	t.Helper()
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rollbackPath := execPath + upgrade.RollbackSuffix
	if err := os.WriteFile(rollbackPath, []byte(oldContent), 0o755); err != nil {
		t.Fatal(err)
	}
	p := &upgrade.PendingUpgrade{
		FromVersion:  "0.2.0",
		ToVersion:    "0.3.0",
		MD5:          fileMD5Of(newContent),
		RollbackPath: rollbackPath,
		RollbackMD5:  fileMD5Of(oldContent),
		ReplacedAt:   1700000000,
		State:        state,
	}
	if err := upgrade.SavePending(stateDir, p); err != nil {
		t.Fatal(err)
	}
	return p
}

func fileMD5Of(content string) string {
	sum := md5.Sum([]byte(content))
	return hex.EncodeToString(sum[:])
}

func TestReconcileLegacyUpgrades_NoPending(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "manage-agent")
	if err := os.WriteFile(execPath, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{DataDir: filepath.Join(dir, "data")}

	if reconcileLegacyUpgrades(cfg, execPath, logx.Nop()) {
		t.Fatal("expected no rollback when nothing is pending")
	}
}

func TestReconcileLegacyUpgrades_TaskChannelRolledBack(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "manage-agent")
	if err := os.WriteFile(execPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 任务通道状态目录 = 二进制同目录。
	writePending(t, filepath.Dir(execPath), execPath, "old-binary", "new-binary", upgrade.PendingStatePending)

	cfg := &config.Config{DataDir: filepath.Join(dir, "data")}
	if !reconcileLegacyUpgrades(cfg, execPath, logx.Nop()) {
		t.Fatal("expected rollback when the running binary is back at the previous version")
	}
	loaded, err := upgrade.LoadPending(filepath.Dir(execPath))
	if err != nil {
		t.Fatal(err)
	}
	if loaded == nil || loaded.State != upgrade.PendingStateRolledBack {
		t.Fatalf("pending should be marked rolled_back, got %+v", loaded)
	}
}

func TestReconcileLegacyUpgrades_AlreadyRolledBackIsNoop(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "manage-agent")
	if err := os.WriteFile(execPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	writePending(t, filepath.Dir(execPath), execPath, "old-binary", "new-binary", upgrade.PendingStateRolledBack)

	cfg := &config.Config{DataDir: filepath.Join(dir, "data")}
	if reconcileLegacyUpgrades(cfg, execPath, logx.Nop()) {
		t.Fatal("already rolled_back pending must not trigger another rollback (no restart loop)")
	}
}

func TestReconcileLegacyUpgrades_ConfirmsNewVersion(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "manage-agent")
	// 当前二进制就是升级目标 → 确认升级、清掉 pending、不退出。
	if err := os.WriteFile(execPath, []byte("new-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	writePending(t, filepath.Dir(execPath), execPath, "old-binary", "new-binary", upgrade.PendingStatePending)

	cfg := &config.Config{DataDir: filepath.Join(dir, "data")}
	if reconcileLegacyUpgrades(cfg, execPath, logx.Nop()) {
		t.Fatal("confirmed upgrade must not trigger rollback")
	}
	loaded, err := upgrade.LoadPending(filepath.Dir(execPath))
	if err != nil {
		t.Fatal(err)
	}
	if loaded != nil {
		t.Fatalf("pending should be cleared after confirmation, got %+v", loaded)
	}
}

func TestReconcileLegacyUpgrades_HttpChannelStateDir(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "manage-agent")
	if err := os.WriteFile(execPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	// HTTP 运维通道的状态目录在 <data_dir>/upgrade。
	httpDir := filepath.Join(dir, "data", "upgrade")
	writePending(t, httpDir, execPath, "old-binary", "new-binary", upgrade.PendingStatePending)

	cfg := &config.Config{DataDir: filepath.Join(dir, "data")}
	if !reconcileLegacyUpgrades(cfg, execPath, logx.Nop()) {
		t.Fatal("expected the HTTP channel state dir to be reconciled too")
	}
	loaded, err := upgrade.LoadPending(httpDir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded == nil || loaded.State != upgrade.PendingStateRolledBack {
		t.Fatalf("http pending should be marked rolled_back, got %+v", loaded)
	}
}

func TestReconcileLegacyUpgrades_CorruptStateDoesNotBlockStartup(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "manage-agent")
	if err := os.WriteFile(execPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 状态文件损坏：对账报错，但函数不能返回「需要退出」，也不能 panic。
	if err := os.MkdirAll(filepath.Dir(execPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(execPath), upgrade.PendingFilename), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{DataDir: filepath.Join(dir, "data")}
	if reconcileLegacyUpgrades(cfg, execPath, logx.Nop()) {
		t.Fatal("corrupt state must not trigger rollback")
	}
}
