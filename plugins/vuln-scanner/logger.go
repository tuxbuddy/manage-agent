// logger.go — 最小结构化日志（kv 形态与 agent 侧 logx 对齐，插件独立
// go.mod 不引 logx 依赖，避免树外重量级依赖）。
package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// pluginLogger 输出结构化 kv 日志到 stderr（agent 落盘与 stderr 重定向
// 由插件管理器负责）。
type pluginLogger struct{}

func newLogger() *pluginLogger { return &pluginLogger{} }

func (l *pluginLogger) log(level, msg string, args ...any) {
	var b strings.Builder
	fmt.Fprintf(&b, "%s level=%s %s", time.Now().UTC().Format(time.RFC3339), level, msg)
	for i := 0; i+1 < len(args); i += 2 {
		fmt.Fprintf(&b, " %v=%v", args[i], args[i+1])
	}
	fmt.Fprintln(os.Stderr, b.String())
}

func (l *pluginLogger) Info(msg string, args ...any)  { l.log("info", msg, args...) }
func (l *pluginLogger) Warn(msg string, args ...any)  { l.log("warn", msg, args...) }
func (l *pluginLogger) Error(msg string, args ...any) { l.log("error", msg, args...) }
