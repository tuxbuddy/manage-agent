// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

// Package agentlog 为 agent 模块提供一个简易的 zap 日志记录器，
// 用于替代已删除的 pkg/logger 包。
package agentlog

import (
	"os"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// Config 持有日志记录器的配置项。
type Config struct {
	Level  string
	Module string
	Output string
}

var globalLogger *zap.Logger

// Init 初始化日志记录器并返回它。
func Init(cfg Config) *zap.Logger {
	level := zapcore.InfoLevel
	switch cfg.Level {
	case "debug":
		level = zapcore.DebugLevel
	case "warn":
		level = zapcore.WarnLevel
	case "error":
		level = zapcore.ErrorLevel
	}

	encoderCfg := zap.NewProductionEncoderConfig()
	encoderCfg.TimeKey = "time"
	encoderCfg.EncodeTime = zapcore.ISO8601TimeEncoder

	var ws zapcore.WriteSyncer
	if cfg.Output == "" || cfg.Output == "stdout" {
		ws = zapcore.AddSync(os.Stdout)
	} else {
		f, err := os.OpenFile(cfg.Output, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			ws = zapcore.AddSync(os.Stdout)
		} else {
			ws = zapcore.AddSync(f)
		}
	}

	core := zapcore.NewCore(
		zapcore.NewJSONEncoder(encoderCfg),
		ws,
		level,
	)

	globalLogger = zap.New(core).With(zap.String("module", cfg.Module))
	return globalLogger
}

// Sync 刷新日志记录器的缓冲。
func Sync() {
	if globalLogger != nil {
		globalLogger.Sync()
	}
}
