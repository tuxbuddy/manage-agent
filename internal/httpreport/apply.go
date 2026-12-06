package httpreport

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const commandTimeout = 10 * time.Minute

// allowedPathPrefixes 是 agent 允许落盘的仓库配置目录。
var allowedPathPrefixes = []string{
	"/etc/yum.repos.d/",
	"/etc/pki/rpm-gpg/",
	"/etc/apt/sources.list.d/",
	"/usr/share/keyrings/",
}

// allowedCommands 是允许 agent 执行的刷新命令白名单。
var allowedCommands = map[string]bool{
	"dnf makecache":     true,
	"dnf -y makecache":  true,
	"apt-get update":    true,
	"apt-get update -y": true,
	"apt-get -y update": true,
}

// ApplyRepository 落盘一个仓库配置并（可选）执行刷新命令。
// root 为 "/" 时直接写系统目录；测试可指向临时目录。
func ApplyRepository(ctx context.Context, root string, runCommands bool, config NodeConfig) error {
	if root == "" {
		root = "/"
	}
	written := 0
	for _, file := range config.Files {
		target, err := resolveApplyPath(root, file.Path)
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if file.Mode != "" {
			parsed, err := strconv.ParseUint(file.Mode, 8, 32)
			if err != nil || parsed > 0o755 {
				return fmt.Errorf("invalid file mode %q for %s", file.Mode, file.Path)
			}
			mode = os.FileMode(parsed)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return fmt.Errorf("create dir for %s: %w", file.Path, err)
		}
		if err := os.WriteFile(target, []byte(file.Content), mode); err != nil {
			return fmt.Errorf("write %s: %w", file.Path, err)
		}
		written++
	}
	if written == 0 {
		return fmt.Errorf("repository config contains no files")
	}
	if !runCommands {
		return nil
	}
	for _, command := range config.Commands {
		command = strings.TrimSpace(command)
		if command == "" {
			continue
		}
		if !allowedCommands[command] {
			return fmt.Errorf("refusing to run non-allowlisted command %q", command)
		}
		parts := strings.Fields(command)
		runCtx, cancel := context.WithTimeout(ctx, commandTimeout)
		output, err := exec.CommandContext(runCtx, parts[0], parts[1:]...).CombinedOutput()
		cancel()
		if err != nil {
			return fmt.Errorf("run %q: %w: %s", command, err, truncate(strings.TrimSpace(string(output)), 300))
		}
	}
	return nil
}

// resolveApplyPath 规范化路径并强制落在白名单目录内。
func resolveApplyPath(root, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsRune(raw, 0) || strings.Contains(raw, `\`) {
		return "", fmt.Errorf("invalid file path %q", raw)
	}
	clean := path.Clean(raw)
	if !strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("file path must be absolute: %q", raw)
	}
	allowed := false
	for _, prefix := range allowedPathPrefixes {
		if strings.HasPrefix(clean, prefix) {
			allowed = true
			break
		}
	}
	if !allowed {
		return "", fmt.Errorf("file path %q is outside the repository config allowlist", raw)
	}
	relative := strings.TrimPrefix(clean, "/")
	return filepath.Join(root, filepath.FromSlash(relative)), nil
}
