// Package attrib 是 kernel-monitor 容器归属接入层（manage-agent#82）：
// 复用 plugins/sdk/containerattr（自 os-monitor #69 抽出的共享归属引擎）
// 的扫描/解析/标签语义，按配置开关与基数上限产出容器目录列表。
package attrib

import (
	"os"
	"path/filepath"
	"strconv"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/containerattr"
)

// Scan 在 container_attribution.enabled=true 时扫描 cgroup 树，返回
// 容器条目（按 rel 稳定排序，受 TopK/MaxGroups/MaxDepth 基数上限约束）。
// 未开启（默认）直接返回 nil——不触达文件系统，零读文件零增量开销；
// 容器发现失败返回空（只影响容器行，宿主行照常）。
func Scan(cfg *config.AppConfig, base string) []containerattr.Entry {
	if cfg == nil || !cfg.ContainerAttribution.Enabled {
		return nil
	}
	entries, _ := containerattr.Scan(base,
		cfg.ContainerAttribution.MaxGroups, cfg.ContainerAttribution.MaxDepth)
	topK := cfg.ContainerAttribution.TopK
	if topK <= 0 {
		topK = config.DefaultContainerTopK
	}
	if len(entries) > topK {
		entries = entries[:topK]
	}
	return entries
}

// Tags 返回与 #69 逐字对齐的容器标签（container_id + 可归属时的
// pod_uid/container_qos/container_runtime）；每次返回新 map 避免共享写。
func Tags(a containerattr.Attribution) map[string]string {
	return containerattr.TagsOf(a)
}

// NetnsFile 读取容器 netns 的 /proc/<pid>/net/<name>（通过 cgroup 目录
// 找到的 pid）；容器无可见进程或读取失败返回 ok=false（该容器本轮网络
// 行缺席，绝不猜 netns）。
func NetnsFile(procRoot string, e containerattr.Entry, name string) (string, bool) {
	if procRoot == "" {
		procRoot = "/proc"
	}
	if e.ProcDir == "" {
		return "", false
	}
	pid, ok := containerattr.FirstPID(e.ProcDir, containerattr.DefaultMaxProcDepth)
	if !ok {
		return "", false
	}
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "net", name))
	if err != nil {
		return "", false
	}
	return string(raw), true
}

// Dir 返回容器条目优先使用的 cgroup 目录（v2 unified 优先，v1 回落
// memory/cpu 树）；缺失返回空。
func Dir(e containerattr.Entry) string {
	return e.Dir(containerattr.KindUnified, containerattr.KindMemory, containerattr.KindCPU)
}

// V2Dir 返回容器条目的 cgroup v2 统一层目录（memory.events / *.pressure
// 仅 v2 存在；v1 返回空——该容器行缺席不伪造）。
func V2Dir(e containerattr.Entry) string {
	return e.Dir(containerattr.KindUnified)
}
