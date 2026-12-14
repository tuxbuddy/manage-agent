package main

import (
	"context"
	"path/filepath"

	"github.com/oekit/logx"

	"github.com/tuxbuddy/manage-agent/internal/config"
	"github.com/tuxbuddy/manage-agent/internal/httpreport"
	"github.com/tuxbuddy/manage-agent/internal/selfupdate"
)

// selfUpdateReporterEnabled 判定是否启动自升级事件补报（规格 §9.3 / M4）：
// 需要 HTTP 控制面模式 + self_update.report_to_control_plane 开启。
func selfUpdateReporterEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.ControlPlane.Enabled && cfg.SelfUpdate.ReportToControlPlane
}

// startSelfUpdateReporter 启动自升级事件补报。
//
// 身份（agent_id / token）从 <data_dir>/http-agent-state.json 热读：首次注册
// 发生在本函数之后、控制面重注册会换 token，静态快照都会过期，所以每次上报
// 都重新读状态文件（Identity 回调）。
func startSelfUpdateReporter(ctx context.Context, cfg *config.Config, log logx.Logger) {
	if !selfUpdateReporterEnabled(cfg) {
		return
	}
	dir := filepath.Join(cfg.DataDir, "selfupdate")
	r := selfupdate.NewReporter(cfg.ControlPlane.BaseURL, 0, "",
		filepath.Join(dir, "journal.jsonl"), filepath.Join(dir, "report.offset"), log)
	r.Identity = func() (uint64, string, error) {
		state, err := httpreport.LoadState(cfg.ControlPlane.StateFile, cfg.DataDir)
		if err != nil || state == nil {
			return 0, "", err
		}
		return state.AgentID, state.AgentToken, nil
	}
	log.Info("self-update event reporter started",
		"base_url", cfg.ControlPlane.BaseURL,
		"report_interval", r.Interval)
	go r.Run(ctx)
}
