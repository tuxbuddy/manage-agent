// Package logger 提供日志管理功能（与 os-monitor / kernel-monitor 插件
// 同构；各插件独立进程、独立模块，各自携带一份实现）。
package logger

import (
	"fmt"
	"time"
)

// Logger 日志管理
type Logger struct {
	level string
}

// logger 是包级单例，由 InitLogger 初始化。
var logger *Logger

// InitLogger 初始化全局 logger。
// level 取值为 "debug"/"info"/"warn"/"error" 之一：
//   - debug：输出 DEBUG/INFO/WARN/ERROR；
//   - info： 输出 INFO/WARN/ERROR（默认）；
//   - warn 或 error：仅输出 WARN/ERROR。
func InitLogger(level string) error {
	logger = &Logger{level: level}
	return nil
}

// levelOrDefault 返回生效级别：未 InitLogger 时（如单测）按 "info" 缺省，
// 避免包级单例未初始化导致的空指针 panic。
func (l *Logger) levelOrDefault() string {
	if l == nil {
		return "info"
	}
	return l.level
}

// Info 以 INFO 级别输出格式化日志。
func Info(format string, a ...any) {
	lvl := logger.levelOrDefault()
	if !(lvl == "warn" || lvl == "error") {
		doLog("INFO", format, a...)
	}
}

// Debug 在 Debug 模式下输出格式化日志，非 Debug 模式下不输出。
func Debug(format string, a ...any) {
	if logger.levelOrDefault() == "debug" {
		doLog("DEBUG", format, a...)
	}
}

// Warn 以 WARN 级别输出格式化日志。
func Warn(format string, a ...any) {
	doLog("WARN", format, a...)
}

// Error 以 ERROR 级别输出格式化日志。
func Error(format string, a ...any) {
	doLog("ERROR", format, a...)
}

// doLog 是底层格式化输出函数，按 "<时间> [<级别>] <消息>" 的格式打印到标准输出。
func doLog(level string, format string, a ...any) {
	fmt.Printf("%v [%v] %v\n", time.Now(), level, fmt.Sprintf(format, a...))
}
