// Package containerattr 是插件共享的容器归属引擎（manage-agent#82 D1-A：
// 从 os-monitor collector/container（#69）抽出的 cgroup/netns 归属逻辑，
// os-monitor 与 kernel-monitor 同步消费同一份语义，避免跨插件漂移）。
//
// 设计取 #69 的轻量 cgroup 扫描：不依赖 kubelet/CRI，容器发现失败只影响
// 容器行，宿主行照常输出（华佗口径）。
//
// 归属只信 cgroup 文件系统能诚实提供的字段：
//   - container_id：64 位运行时 ID（必需，缺失即非容器，不发容器行）；
//   - pod_uid / container_qos：仅 kubepods 路径可解析时携带；
//   - container_runtime：路径可识别的运行时（containerd/crio/docker）。
//
// container_name / container_namespace / container_hostname 需要 CRI 或
// pod spec 元数据，本实现不猜测、缺席即省略。
package containerattr

import (
	"regexp"
	"strings"
)

// Attribution 是从 cgroup 相对路径解析出的容器归属（字段缺席 = 路径中
// 无法诚实得出，绝不猜）。
type Attribution struct {
	ContainerID string // 64 位运行时 ID（ok=true 时非空）
	PodUID      string // kubepods pod UID（归一化为连字符形态；非 k8s 为空）
	QoS         string // guaranteed / burstable / besteffort（仅 kubepods 路径）
	Runtime     string // containerd / crio / docker（路径可识别时）
}

// cgroup 路径形态（口径对齐 ebpf-sensor internal/cri 的 ParseCgroupRef，
// 按插件模块边界独立实现）：
//   - v2 systemd 驱动：/kubepods.slice/kubepods-burstable-pod<uid>.slice/cri-containerd-<id>.scope
//   - v1 cgroupfs 驱动：/kubepods/burstable/pod<uid>/<id> 或 /docker/<id>
//   - kind 实测 UID 内连字符被转成下划线，解析后归一化回连字符。
var (
	reScopeContainer = regexp.MustCompile(`(cri-containerd|crio|docker)-([0-9a-f]{64})\.scope`)
	rePodSliceUID    = regexp.MustCompile(`kubepods[^/]*-pod([0-9a-f_-]{36})\.slice`)
	reV1PathID       = regexp.MustCompile(`(?:^|/)([0-9a-f]{64})(?:\.scope)?$`)
	reV1PodDir       = regexp.MustCompile(`(?:^|/)pod([0-9a-f_-]{36})(?:$|/)`)
	reAnyContainerID = regexp.MustCompile(`([0-9a-f]{64})`)
)

// runtimeName 把 scope 前缀归一化为运行时名。
func runtimeName(prefix string) string {
	switch prefix {
	case "cri-containerd":
		return "containerd"
	case "crio":
		return "crio"
	case "docker":
		return "docker"
	}
	return ""
}

// normalizePodUID 把 systemd 形态（连字符转下划线）的 UID 归一化回标准
// UUID 形态；长度/字符不合法返回空（不猜）。
func normalizePodUID(s string) string {
	s = strings.ReplaceAll(s, "_", "-")
	if len(s) != 36 {
		return ""
	}
	return s
}

// inContainerTree 判断路径是否处于已知容器运行时目录树（kubepods /
// docker / containerd / cri-o）；裸 64-hex 目录必须过这道闸才采信。
func inContainerTree(rel string) bool {
	return strings.Contains(rel, "kubepods") ||
		strings.Contains(rel, "/docker") || strings.HasPrefix(rel, "docker") ||
		strings.Contains(rel, "cri-containerd") || strings.Contains(rel, "crio")
}

// ParseAttribution 解析 cgroup 相对路径（以 "/" 开头或纯相对段均可）的
// 容器归属；非容器路径返回 ok=false（宿主 cgroup 不发容器行）。
func ParseAttribution(rel string) (Attribution, bool) {
	if rel == "" || rel == "/" {
		return Attribution{}, false
	}
	isK8s := strings.Contains(rel, "kubepods")

	var a Attribution
	// systemd scope 形态（v2 常见）。
	if m := reScopeContainer.FindStringSubmatch(rel); m != nil {
		a.Runtime = runtimeName(m[1])
		a.ContainerID = m[2]
	}
	// cgroupfs 目录形态（v1 常见）：路径末段即容器 ID。裸 64-hex 目录只在
	// 明确处于容器运行时目录树时才采信（避免宿主的偶发 64-hex 路径误判）。
	if a.ContainerID == "" {
		if m := reV1PathID.FindStringSubmatch(rel); m != nil && inContainerTree(rel) {
			a.ContainerID = m[1]
			switch {
			case strings.Contains(rel, "/docker") || strings.HasPrefix(rel, "docker"):
				a.Runtime = "docker"
			case strings.Contains(rel, "cri-containerd"):
				a.Runtime = "containerd"
			case strings.Contains(rel, "crio"):
				a.Runtime = "crio"
			}
		}
	}
	// 兜底：路径任意位置的 64 位 ID，同样要求处于容器运行时目录树。
	if a.ContainerID == "" {
		m := reAnyContainerID.FindStringSubmatch(rel)
		if m == nil {
			return Attribution{}, false
		}
		if inContainerTree(rel) {
			a.ContainerID = m[1]
		} else {
			return Attribution{}, false
		}
	}

	// kubepods 专属字段（非 k8s 路径保持缺席）。
	if isK8s {
		if m := rePodSliceUID.FindStringSubmatch(rel); m != nil {
			a.PodUID = normalizePodUID(m[1])
		} else if m := reV1PodDir.FindStringSubmatch(rel); m != nil {
			a.PodUID = normalizePodUID(m[1])
		}
		// QoS 只在 kubepods 路径段判定（v1 段形态 /besteffort/，v2 slice
		// 形态 kubepods-besteffort-pod…）。
		switch {
		case strings.Contains(rel, "besteffort"):
			a.QoS = "besteffort"
		case strings.Contains(rel, "burstable"):
			a.QoS = "burstable"
		case strings.Contains(rel, "guaranteed"):
			a.QoS = "guaranteed"
		}
	}
	return a, true
}

// TagsOf 把归属转成指标标签（缺席字段省略，不猜；容器标签命名逐字对齐
// os-monitor #69：container_id + 可归属时的 pod_uid/container_qos/
// container_runtime；name/hostname/namespace 需 CRI，cgroup 路径不伪造）。
func TagsOf(a Attribution) map[string]string {
	tags := map[string]string{"container_id": a.ContainerID}
	if a.PodUID != "" {
		tags["pod_uid"] = a.PodUID
	}
	if a.QoS != "" {
		tags["container_qos"] = a.QoS
	}
	if a.Runtime != "" {
		tags["container_runtime"] = a.Runtime
	}
	return tags
}
