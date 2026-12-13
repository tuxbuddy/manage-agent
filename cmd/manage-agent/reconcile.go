package main

import (
	"os"
	"path/filepath"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/upgrade"
)

// resolveExecPath 返回当前运行二进制的绝对路径（解析符号链接）。
func resolveExecPath() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, rerr := filepath.EvalSymlinks(p); rerr == nil {
		p = resolved
	}
	return p, nil
}

// reconcileLegacyUpgrades 在进程启动早期结清**旧两条升级通道**留下的 pending 记录。
//
// 背景（issue #4 文档 §7 的已知差距）：任务通道的对账原本只挂在
// Upgrader.Execute 的 recoverOnce 上 —— 新版本二进制启动即崩溃、且此后
// 再也收不到升级任务时，节点永远停在坏版本上没人来救。HTTP 运维通道的
// 对账也只在 ops 轮询启动后才跑。这里把两条通道的状态目录都在启动路径上
// 对账一次，让「升级失败自动回滚」不依赖后续任务到达。
//
// 返回 true 表示磁盘上的二进制已被恢复为旧版本（当前进程内存里跑的还是
// 新字节），调用方应立即退出，让 supervisor 用恢复后的版本重新拉起 ——
// 与 selfupdate.Bootstrap 的回滚语义一致。pending 在返回前已被标记为
// rolled_back，因此不会出现「每次启动都回滚一次」的循环。
func reconcileLegacyUpgrades(cfg *config.Config, execPath string, log logx.Logger) bool {
	dirs := []string{
		// 任务通道：Upgrader.Config.StateDir 为空时回退到二进制同目录
		// （见 internal/upgrade/upgrader.go 的 stateDir）。
		filepath.Dir(execPath),
		// HTTP 运维通道：固定在 <data_dir>/upgrade（见 internal/httpreport/background.go）。
		filepath.Join(cfg.DataDir, "upgrade"),
	}
	for _, dir := range dirs {
		res, err := upgrade.ReconcilePending(upgrade.ReconcileConfig{
			ExecPath: execPath,
			StateDir: dir,
			Log:      log,
		})
		if err != nil {
			// 对账失败不能挡住 agent 启动：状态文件损坏时留日志，由后续升级任务重试。
			log.Warn("upgrade pending reconcile failed", "state_dir", dir, logx.ErrKey, err)
			continue
		}
		if res.Pending == nil {
			continue
		}
		log.Info("upgrade pending reconciled",
			"state_dir", dir,
			"reason", res.Reason,
			"rolled_back", res.RolledBack,
			"confirmed", res.Confirmed,
			"to_version", res.Pending.ToVersion)
		if res.RolledBack {
			return true
		}
	}
	return false
}
