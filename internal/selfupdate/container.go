package selfupdate

import (
	"os"
	"strings"
)

// FileSystem 是容器判定需要的文件系统能力（抽成接口以便单测）。
type FileSystem interface {
	Exists(path string) bool
	ReadFile(path string) ([]byte, error)
	Getenv(key string) string
}

// OSFileSystem 是真实文件系统实现。
type OSFileSystem struct{}

// Exists 判断路径是否存在。
func (OSFileSystem) Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// ReadFile 读取文件。
func (OSFileSystem) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// Getenv 读取环境变量。
func (OSFileSystem) Getenv(key string) string { return os.Getenv(key) }

// DetectContainer 判断当前是否运行在容器里。
func DetectContainer(fs FileSystem) bool { return DetectContainerReason(fs) != "" }

// DetectContainerReason 返回命中的判定依据；不在容器里时返回空串。
//
// 判定项：docker 的 /.dockerenv、podman 的 /run/.containerenv、
// /proc/1/cgroup 里的容器运行时标记、以及 Kubernetes 注入的环境变量。
func DetectContainerReason(fs FileSystem) string {
	if fs == nil {
		return ""
	}
	if fs.Exists("/.dockerenv") {
		return "/.dockerenv exists"
	}
	if fs.Exists("/run/.containerenv") {
		return "/run/.containerenv exists"
	}
	if raw, err := fs.ReadFile("/proc/1/cgroup"); err == nil {
		line := strings.ToLower(string(raw))
		for _, marker := range []string{"docker", "kubepods", "containerd", "libpod"} {
			if strings.Contains(line, marker) {
				return "/proc/1/cgroup mentions " + marker
			}
		}
	}
	if fs.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return "KUBERNETES_SERVICE_HOST is set"
	}
	return ""
}
