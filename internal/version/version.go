// Package version 携带构建期注入的版本信息。
// 由 -ldflags 覆盖：
//
//	go build -ldflags "-X github.com/tuxbuddy/manage-agent/internal/version.Version=1.2.3 ..."
package version

import "fmt"

// Version 是语义化版本号（构建期注入）。
var Version = "dev"

// Commit 是 git 提交短哈希（构建期注入）。
var Commit = "unknown"

// BuildDate 是 ISO 8601 构建时间（构建期注入）。
var BuildDate = "unknown"

// String 返回格式化后的版本字符串。
func String() string {
	return fmt.Sprintf("%s (commit: %s, built: %s)", Version, Commit, BuildDate)
}
