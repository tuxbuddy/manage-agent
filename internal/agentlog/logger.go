// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

// Package agentlog 为 agent 模块提供统一的 logx 日志记录器，
// 用于替代已删除的 pkg/logger 包（2026-12 起 zap 换栈为 oekit/logx）。
package agentlog

import (
	"log/slog"
	"os"

	"github.com/oekit/logx"
)

// Config 持有日志记录器的配置项。
type Config struct {
	Level  string
	Module string
	Output string
}

var globalLogger logx.Logger

// Init 初始化日志记录器并返回它。
func Init(cfg Config) logx.Logger {
	level := logx.ParseLogLevelOr(cfg.Level, logx.LevelInfo)
	if cfg.Output == "" || cfg.Output == "stdout" {
		// NewSlogLogger 缺省即 JSON 输出到 stdout，与旧 zap 编码形态一致。
		globalLogger = logx.NewSlogLogger(cfg.Module, logx.WithLevel(level))
		return globalLogger
	}
	f, err := os.OpenFile(cfg.Output, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		globalLogger = logx.NewSlogLogger(cfg.Module, logx.WithLevel(level))
		return globalLogger
	}
	h := slog.NewJSONHandler(f, &slog.HandlerOptions{Level: toSlogLevel(level)})
	globalLogger = logx.NewSlogLogger(cfg.Module, logx.WithHandler(h), logx.WithLevel(level))
	return globalLogger
}

// Sync 刷新日志记录器的缓冲（logx slog 后端无用户态缓冲，保留入口兼容调用方）。
func Sync() {}

// toSlogLevel 把 logx.Level 映射为 slog.Level（文件输出走原生 JSONHandler 时用）。
func toSlogLevel(l logx.Level) slog.Level {
	switch l {
	case logx.LevelDebug:
		return slog.LevelDebug
	case logx.LevelWarn:
		return slog.LevelWarn
	case logx.LevelError:
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
