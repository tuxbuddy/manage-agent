package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/upgrade"
)

// plantPending 在 stateDir 写一条 pending 记录，便于对账测试。
func plantPending(t *testing.T, stateDir string, p *upgrade.PendingUpgrade) {
	t.Helper()
	if err := upgrade.SavePending(stateDir, p); err != nil {
		t.Fatalf("save pending: %v", err)
	}
}

// currentBinaryMD5 返回当前测试二进制的 md5（对账把「运行中二进制 == 升级
// 目标」判定为确认成功）。
func currentBinaryMD5(t *testing.T) string {
	t.Helper()
	exec, err := os.Executable()
	if err != nil {
		t.Fatalf("executable: %v", err)
	}
	md5, err := upgrade.FileMD5(exec)
	if err != nil {
		t.Fatalf("md5 of test binary: %v", err)
	}
	return md5
}

func baseCfg() *config.Config {
	return &config.Config{
		DataDir:      "/tmp",
		ControlPlane: config.ControlPlaneConfig{},
		SelfUpdate:   config.SelfUpdateConfig{},
	}
}

// TestReconcileTaskUpgradePending_Gating 两个升级通道都关闭时不对账：
// 已存在的 pending 原样保留（门控语义，而不是悄悄结清）。
func TestReconcileTaskUpgradePending_Gating(t *testing.T) {
	cfg := baseCfg()
	stateDir := t.TempDir()
	currentMD5 := currentBinaryMD5(t)
	plantPending(t, stateDir, &upgrade.PendingUpgrade{
		TaskID: "t1", MD5: currentMD5, RollbackPath: "/nonexistent", State: upgrade.PendingStatePending,
	})

	// 门控关闭：pending 必须原样保留。
	reconcileTaskUpgradePending(cfg, logx.Nop())
	got, err := upgrade.LoadPending(stateDir)
	if err != nil || got == nil {
		t.Fatalf("pending should remain after gated skip, got %+v (err=%v)", got, err)
	}
	if got.State != upgrade.PendingStatePending {
		t.Errorf("pending state = %q, want untouched pending", got.State)
	}
}

// TestReconcileUpgradePendingAt_ConfirmsTarget 运行中二进制 == 升级目标 →
// 确认成功并移除 pending（「已替换未确认」的收尾语义）。
func TestReconcileUpgradePendingAt_ConfirmsTarget(t *testing.T) {
	stateDir := t.TempDir()
	currentMD5 := currentBinaryMD5(t)
	plantPending(t, stateDir, &upgrade.PendingUpgrade{
		TaskID: "t2", MD5: currentMD5, RollbackPath: "/nonexistent", State: upgrade.PendingStatePending,
	})

	confirmed, rolledBack := reconcileUpgradePendingAt([]string{stateDir}, logx.Nop())
	if !confirmed || rolledBack {
		t.Fatalf("confirmed=%v rolledBack=%v, want confirmed=true", confirmed, rolledBack)
	}
	if p, _ := upgrade.LoadPending(stateDir); p != nil {
		t.Errorf("pending should be removed after confirmation, got %+v", p)
	}
}

// TestReconcileUpgradePendingAt_RollsBackToPrevious 运行中二进制 == 回滚点
// → 升级未留存，标记 rolled_back（保留追溯信息）。
func TestReconcileUpgradePendingAt_RollsBackToPrevious(t *testing.T) {
	stateDir := t.TempDir()
	currentMD5 := currentBinaryMD5(t)
	plantPending(t, stateDir, &upgrade.PendingUpgrade{
		TaskID: "t3", MD5: "deadbeefdeadbeefdeadbeefdeadbeef",
		RollbackPath: "/nonexistent", RollbackMD5: currentMD5, State: upgrade.PendingStatePending,
	})

	confirmed, rolledBack := reconcileUpgradePendingAt([]string{stateDir}, logx.Nop())
	if confirmed || !rolledBack {
		t.Fatalf("confirmed=%v rolledBack=%v, want rolledBack=true", confirmed, rolledBack)
	}
	p, err := upgrade.LoadPending(stateDir)
	if err != nil || p == nil {
		t.Fatalf("rolled-back record should be retained for audit, got %+v (err=%v)", p, err)
	}
	if p.State != upgrade.PendingStateRolledBack {
		t.Errorf("pending state = %q, want rolled_back", p.State)
	}
}

// TestReconcileUpgradePendingAt_EmptyDirs 无 pending 目录 → no-op，不报错。
func TestReconcileUpgradePendingAt_EmptyDirs(t *testing.T) {
	dir := t.TempDir()
	confirmed, rolledBack := reconcileUpgradePendingAt([]string{filepath.Join(dir, "missing")}, logx.Nop())
	if confirmed || rolledBack {
		t.Errorf("confirmed=%v rolledBack=%v, want both false", confirmed, rolledBack)
	}
}
