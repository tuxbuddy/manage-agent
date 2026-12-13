package main

import (
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/policy"
	"github.com/tuxbuddy/manage-agent/internal/taskrunner"
)

// registerHotConfigFields 登记可热生效的配置项（manage-agent#27）。
//
// 字段名必须与 config.ChangedFields 产出的路径一致（按 yaml 标签展开，如
// taskrunner.workdir_ttl_sec）：名字对不上时 Applier 不会报错，只会把该字段
// 静默归入「待重启」清单——热生效就成了假的。所以这段注册有对应单测兜底
// （cmd/manage-agent/hotconfig_test.go）。
//
// 未登记的字段一律视为「需要重启才生效」，这是安全默认值。
func registerHotConfigFields(a *config.Applier, log logx.Logger,
	rt *config.Runtime, cleaner *taskrunner.WorkDirCleaner, pol *policy.Engine) {
	a.RegisterHot("log.level", func(newCfg, oldCfg *config.Config) error {
		log.SetLevel(logx.ParseLogLevelOr(newCfg.Log.Level, logx.LevelInfo))
		return nil
	})
	a.RegisterHot("heartbeat_interval_sec", func(newCfg, oldCfg *config.Config) error {
		rt.SetHeartbeatIntervalSec(newCfg.HeartbeatInterval)
		return nil
	})
	a.RegisterHot("taskrunner.workdir_ttl_sec", func(newCfg, oldCfg *config.Config) error {
		cleaner.SetTTL(time.Duration(newCfg.Taskrunner.WorkDirTTLSec) * time.Second)
		return nil
	})
	a.RegisterHot("taskrunner.workdir_cleanup_interval_sec", func(newCfg, oldCfg *config.Config) error {
		cleaner.SetInterval(time.Duration(newCfg.Taskrunner.WorkDirCleanupIntervalSec) * time.Second)
		return nil
	})
	// 节点本地策略（manage-agent#29）：所有 policy.* 字段共享一个热回调，
	// 整体替换策略快照。新策略非法时 Update 返回 error，Applier 会把整次
	// 下发判为 REJECTED 并回滚——坏策略不会进入运行态（fail closed）。
	// 注意任何一个 policy.* 字段变化都会触发完整 Update，这是刻意的：
	// 策略是一个整体语义，不允许半新半旧。
	for _, field := range []string{
		"policy.enable",
		"policy.version",
		"policy.deny_commands",
		"policy.allow_commands",
		"policy.deny_actions",
		"policy.max_timeout_sec",
		"policy.restrict_paths",
		"policy.deny_paths",
	} {
		a.RegisterHot(field, func(newCfg, oldCfg *config.Config) error {
			return pol.Update(newCfg.Policy)
		})
	}
}
