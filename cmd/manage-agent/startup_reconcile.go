package main

import (
	"os"
	"path/filepath"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/upgrade"
)

// reconcileTaskUpgradePending 是控制面任务升级通道的启动对账
// （manage-agent#4 收尾：升级后的首次启动如果不再收到升级任务，就永远
// 到不了 upgrade.Upgrader.Execute 里的 recoverOnce 对账 —— 「二进制已替换
// 但升级未确认」的 pending 会一直悬着：既不确认新版本、也不留审计、
// 回滚点也不清理）。本函数在进程启动期把 pending 结清：
//   - 运行中二进制 == 升级目标 → 确认成功（能跑到这里即启动自检通过）；
//   - 运行中二进制 == 回滚点 → 升级未留存，标记 rolled_back；
//   - 两者都不是 → 外部改过二进制，只清状态并留审计，不与人工操作对抗。
//
// 状态目录口径（与写入侧一一对应）：
//   - TCP 任务通道：upgrade.Upgrader 默认把 pending 落在二进制所在目录；
//   - HTTP 运维通道：<data_dir>/upgrade（runOpsLoop 启动时也会对账一次，
//     与这里幂等——同一条 pending 结清后第二次调用是 no-op）。
//
// 门控：两个升级通道都关闭（control_plane.allow_upgrade=false 且
// self_update.enabled=false）时不可能有本包留下的 pending，直接跳过。
// 注意：回滚需要替换二进制；安装目录被 chattr +i 锁住时对账会失败并
// 留在原状（与 upgrade.Upgrader 的对账口径一致，此处不额外开写窗口）。
func reconcileTaskUpgradePending(cfg *config.Config, log logx.Logger) {
	if !cfg.ControlPlane.AllowUpgrade && !cfg.SelfUpdate.Enabled {
		return
	}
	dirs := make([]string, 0, 2)
	// TCP 任务通道：pending 在二进制所在目录（upgrade.Upgrader 的缺省 StateDir）。
	if execPath, err := os.Executable(); err == nil {
		if resolved, rerr := filepath.EvalSymlinks(execPath); rerr == nil {
			execPath = resolved
		}
		dirs = append(dirs, filepath.Dir(execPath))
	} else {
		log.Warn("upgrade startup reconcile: cannot locate executable", logx.ErrKey, err)
	}
	// HTTP 运维通道：pending 在 <data_dir>/upgrade（仅当该通道可能写过）。
	if cfg.ControlPlane.AllowUpgrade && cfg.ControlPlane.EnableOps {
		dirs = append(dirs, filepath.Join(cfg.DataDir, "upgrade"))
	}
	confirmed, rolledBack := reconcileUpgradePendingAt(dirs, log)
	if confirmed || rolledBack {
		log.Info("upgrade startup reconcile done", "confirmed", confirmed, "rolled_back", rolledBack)
	}
}

// reconcileUpgradePendingAt 对一组状态目录逐个结清 pending；返回是否有
// 「确认成功」与「恢复回滚点」动作。对账本身失败只告警不阻断启动
// （升级失败自动回滚是自愈机制，不能反过来卡死 agent 主流程）。
func reconcileUpgradePendingAt(dirs []string, log logx.Logger) (bool, bool) {
	confirmed, rolledBack := false, false
	for _, dir := range dirs {
		res, err := upgrade.ReconcilePending(upgrade.ReconcileConfig{
			StateDir: dir,
			Log:      log,
		})
		if err != nil {
			log.Warn("upgrade startup reconcile failed", "dir", dir, logx.ErrKey, err)
			continue
		}
		if res.Pending == nil {
			continue
		}
		log.Info("upgrade pending reconciled at startup",
			"dir", dir,
			"to_version", res.Pending.ToVersion,
			"confirmed", res.Confirmed,
			"rolled_back", res.RolledBack,
			"reason", res.Reason)
		confirmed = confirmed || res.Confirmed
		rolledBack = rolledBack || res.RolledBack
	}
	return confirmed, rolledBack
}
