package agentlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oekit/logx"
)

// TestSetLevelAtRuntime 验证运行期调级真的生效（manage-agent#27 的 log.level
// 热生效依赖它）。
//
// 覆盖文件输出路径：这条路径用的是消费方自带的 slog.Handler，级别过滤必须
// 由 logx 侧的原子级别承担，否则 SetLevel 只是改了个没人看的值。
func TestSetLevelAtRuntime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.log")
	logger := Init(Config{Level: "info", Module: "agent", Output: path})

	logger.Debug("before-change")
	logger.SetLevel(logx.ParseLogLevelOr("debug", logx.LevelInfo))
	logger.Debug("after-change")
	Sync()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if strings.Contains(string(data), "before-change") {
		t.Fatalf("debug line should be dropped at info level: %s", data)
	}
	if !strings.Contains(string(data), "after-change") {
		t.Fatalf("debug line should be emitted after SetLevel(debug): %s", data)
	}
}

// TestSetLevelAtRuntime_DisablesVerbose 验证调低级别后冗余日志真的被拦掉。
func TestSetLevelAtRuntime_DisablesVerbose(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.log")
	logger := Init(Config{Level: "debug", Module: "agent", Output: path})

	logger.Debug("verbose-line")
	logger.SetLevel(logx.ParseLogLevelOr("error", logx.LevelInfo))
	logger.Debug("verbose-line-after")
	Sync()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if !strings.Contains(string(data), "verbose-line") {
		t.Fatalf("debug line should be emitted at debug level: %s", data)
	}
	if strings.Contains(string(data), "verbose-line-after") {
		t.Fatalf("debug line should be dropped after SetLevel(error): %s", data)
	}
}
