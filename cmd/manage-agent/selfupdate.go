package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/agentlog"
	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/protect"
	"github.com/tuxbuddy/manage-agent/internal/selfupdate"
	"github.com/tuxbuddy/manage-agent/internal/version"
)

// startSelfUpdate 启动独立自助升级通道（spec: 2026-12-13-self-update-design）。
//
// 顺序很重要：
//  1. 先做启动期自愈 —— 上次升级没能确认成功（崩溃循环或自检失败）时，
//     自动回滚到上一版本并退出，让 supervisor 用旧二进制重新拉起；
//  2. 再起轮询 loop —— 它不依赖控制面任务，也不依赖 SSH。
//
// 该通道在 HTTP 控制面模式与旧 gateway 帧模式下同样运行：它本来就不依赖控制面。
func startSelfUpdate(ctx context.Context, cfg *config.Config, configPath string,
	applier *config.Applier, log logx.Logger) *selfupdate.Settings {
	su := cfg.SelfUpdate

	execPath, err := resolveExecPath()
	if err != nil {
		log.Warn("self-update: cannot locate executable", logx.ErrKey, err)
		return nil
	}

	dir := filepath.Join(cfg.DataDir, "selfupdate")
	prevPath := filepath.Join(filepath.Dir(execPath), filepath.Base(execPath)+".prev")
	journal := &selfupdate.Journal{Path: filepath.Join(dir, "journal.jsonl")}

	// 容器形态：二进制来自镜像，替换容器可写层会在 Pod 重建后丢失，
	// 因此不启这条通道（集群内节点的升级走镜像滚动）。
	if selfUpdateContainerGate(selfupdate.OSFileSystem{}, journal, log) {
		return nil
	}

	// 安装目录被 chattr +i 锁住，替换二进制前必须开一个可写窗口。
	unprotect := func(dir string) error {
		protect.Unprotect(dir, log)
		return nil
	}
	protectDir := func(dir string) error {
		protect.Protect(dir, log)
		return nil
	}

	// 启动期自愈：可能触发回滚并退出。
	res, err := selfupdate.Bootstrap(selfupdate.BootstrapConfig{
		Dir:             dir,
		CurrentVersion:  version.Version,
		MaxBootAttempts: su.MaxBootAttempts,
		Swapper: &selfupdate.Swapper{
			ExecPath:  execPath,
			PrevPath:  prevPath,
			Unprotect: unprotect,
			Protect:   protectDir,
		},
		Journal: journal,
		SelfCheck: func(p *selfupdate.Pending) error {
			return selfUpdateSelfCheck(cfg, configPath, p)
		},
	})
	if err != nil {
		log.Error("self-update: bootstrap failed", logx.ErrKey, err)
		return nil
	}
	if res.RolledBack {
		log.Error("self-update: rolled back to the previous version; exiting for supervisor restart",
			"reason", res.Reason)
		agentlog.Sync()
		os.Exit(0)
	}

	settings := selfupdate.NewSettings(su.Enabled, su.Channel,
		time.Duration(su.PollIntervalSec)*time.Second, su.MaxVersion)
	registerSelfUpdateHotFields(applier, settings, log)

	loop := selfupdate.NewLoop(selfupdate.LoopConfig{
		Enabled:            su.Enabled,
		ManifestURL:        su.ManifestURL,
		Channel:            su.Channel,
		KeysFile:           su.KeysFile,
		RevokedKeysFile:    su.RevokedKeysFile,
		CAFile:             su.CAFile,
		InsecureSkipVerify: su.InsecureSkipVerify,
		AuthToken:          su.AuthToken,
		PollInterval:       time.Duration(su.PollIntervalSec) * time.Second,
		Jitter:             time.Duration(su.JitterSec) * time.Second,
		DownloadTimeout:    time.Duration(su.DownloadTimeoutSec) * time.Second,
		MinFreeMB:          su.MinFreeMB,
		MaxVersion:         su.MaxVersion,
		AllowDowngrade:     su.AllowDowngrade,
		AllowInContainer:   su.AllowInContainer,
		Dir:                dir,
		ExecPath:           execPath,
		PrevPath:           prevPath,
		CurrentVersion:     version.Version,
		UnprotectDir:       unprotect,
		ProtectDir:         protectDir,
		Settings:           settings,
	}, log)

	log.Info("self-update channel started",
		"enabled", su.Enabled,
		"manifest_url", su.ManifestURL,
		"channel", su.Channel,
		"dir", dir)
	go loop.Run(ctx)
	return settings
}

// registerSelfUpdateHotFields 登记 self_update 段里可热生效的字段。
//
// 只有显式登记的字段才会热生效；未登记的（如 manifest_url、keys_file）
// 控制面回执是 PENDING_RESTART —— 这是仓内既定纪律，不谎称已生效。
// selfUpdateContainerGate 是容器形态的入口闸门：命中时记一条 deferred 事件
// （规格 §8.6 —— 跳过升级也必须留痕，否则运维看到的是「既没升也没原因」）
// 并返回 true，调用方据此不启动自更新通道。
func selfUpdateContainerGate(fs selfupdate.FileSystem, journal *selfupdate.Journal, log logx.Logger) bool {
	reason := selfupdate.DetectContainerReason(fs)
	if reason == "" {
		return false
	}
	log.Info("self-update: container environment detected; upgrade must go through image rollout",
		"reason", reason)
	_ = journal.Append(selfupdate.Event{
		Event:  selfupdate.EventDeferred,
		Detail: "container environment (" + reason + "): upgrade must go through image rollout",
	})
	return true
}

func registerSelfUpdateHotFields(a *config.Applier, settings *selfupdate.Settings, log logx.Logger) {
	if a == nil || settings == nil {
		return
	}
	a.RegisterHot("self_update.enabled", func(newCfg, oldCfg *config.Config) error {
		settings.SetEnabled(newCfg.SelfUpdate.Enabled)
		log.Info("self-update: enabled toggled", "enabled", newCfg.SelfUpdate.Enabled)
		return nil
	})
	a.RegisterHot("self_update.channel", func(newCfg, oldCfg *config.Config) error {
		settings.SetChannel(newCfg.SelfUpdate.Channel)
		return nil
	})
	a.RegisterHot("self_update.poll_interval_sec", func(newCfg, oldCfg *config.Config) error {
		settings.SetPollInterval(time.Duration(newCfg.SelfUpdate.PollIntervalSec) * time.Second)
		return nil
	})
	a.RegisterHot("self_update.max_version", func(newCfg, oldCfg *config.Config) error {
		settings.SetMaxVersion(newCfg.SelfUpdate.MaxVersion)
		return nil
	})
}

// selfUpdateSelfCheck 是升级后的启动自检：版本对得上、配置能重新解析、
// 数据目录可写。任何一项不通过都判定升级不健康，触发自动回滚。
func selfUpdateSelfCheck(cfg *config.Config, configPath string, p *selfupdate.Pending) error {
	if p != nil && p.ToVersion != "" && versionKnown() && version.Version != p.ToVersion {
		return fmt.Errorf("running version %q does not match upgrade target %q", version.Version, p.ToVersion)
	}
	if configPath != "" {
		if _, err := config.Load(configPath); err != nil {
			return fmt.Errorf("reload config: %w", err)
		}
	}
	if cfg != nil && cfg.DataDir != "" {
		if err := checkDirWritable(cfg.DataDir); err != nil {
			return fmt.Errorf("data dir is not writable: %w", err)
		}
	}
	return nil
}

// versionKnown 判断构建期版本号是否可信。
//
// 开发构建的版本号是 "dev"（internal/version 的缺省值），拿它跟升级目标比对
// 必然不等，会把每次升级都判成不健康 —— 因此 dev 构建跳过版本比对。
func versionKnown() bool {
	v := strings.TrimSpace(version.Version)
	return v != "" && v != "dev"
}

// checkDirWritable 用临时文件验证目录可写。
func checkDirWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".selfupdate-write-check-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}
