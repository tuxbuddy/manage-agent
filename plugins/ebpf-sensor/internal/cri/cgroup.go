// Package cri 实现 eBPF 事件的容器/K8s 元数据只读富化（manage-agent#15）。
//
// 数据通路：
//   1. /proc/<pid>/cgroup → cgroup 路径（v1/v2、systemd/docker 驱动、
//      containerd/cri-o/docker 运行时目录形态）→ container_id + pod UID；
//   2. 本地 CRI socket（containerd/cri-o/k3s）gRPC ListPodSandbox +
//      ListContainers → container_id → {namespace, pod_name, container_name,
//      pod_uid}（短 TTL 缓存，处理「事件先到、CRI 后同步」的窗口与短生命周期
//      容器退出后的缓存回收）；
//   3. 任一环节不可用（无 socket、无权限、解析失败）→ 如实返回“未解析”，
//      事件不带容器标签，绝不猜测；非容器环境整体跳过（不报错刷屏）。
//
// 隐私与基数：标签只挂在已有 pid 维度的聚合输出上（Top-K），未解析即省略；
// K8s API 查询不在本进程（控制面侧职责，#15 建议方案）。
package cri

import (
	"bufio"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// ContainerRef 是从 /proc/<pid>/cgroup 解析出的容器标识（可能只有部分字段）。
type ContainerRef struct {
	ID     string // 64-hex 容器 ID（运行时无关）
	PodUID string // kubepods pod<UID> 中的 UID（可能为空）
	Runtime string // containerd / crio / docker（识别来源，未知为空）
}

// cgroup v2 systemd 形态：
//   0::/kubepods.slice/kubepods-pod<uid>.slice/cri-containerd-<id>.scope
//   0::/kubepods.slice/kubepods-besteffort-pod<uid>.slice/crio-<id>.scope
// kind（kubelet systemd 驱动）实测 UID 内的连字符被转成下划线：
//   kubelet-kubepods-burstable-pod632ae3d4_d7f5_4fb0_8a4f_ded92e4b3a71.slice
// —— 因此 UID 字符类同时接受 - 与 _，解析后再归一化回连字符。
var reV2ContainerScope = regexp.MustCompile(`(cri-containerd|crio|docker)-([0-9a-f]{64})\.scope`)
var rePodUID = regexp.MustCompile(`kubepods[^/]*-pod([0-9a-f_-]{36})\.slice`)

// cgroup v1 形态（docker 驱动）：…/kubepods/pod<uid>/<64hex> 或 /docker/<64hex>。
var reV1PathContainer = regexp.MustCompile(`(?:^|/)([0-9a-f]{64})(?:\.scope)?$`)
var reV1PodDir = regexp.MustCompile(`(?:^|/)pod([0-9a-f_-]{36})(?:$|/)`)

// reAnyContainerID 兜底匹配 cgroup 路径任意位置的 64-hex 容器 ID。
var reAnyContainerID = regexp.MustCompile(`([0-9a-f]{64})`)

// ParseCgroupRef 从 cgroup 路径（单行,如 "0::/kubepods.slice/…"）解析容器标识。
// 解析失败返回 ok=false（调用方如实省略标签）。
func ParseCgroupRef(line string) (ContainerRef, bool) {
	line = strings.TrimSpace(line)
	// 取 v2 的 "0::" 后段，或 v1 行的最后一段（层级）。
	if idx := strings.Index(line, "::"); idx >= 0 {
		line = line[idx+2:]
	} else if idx := strings.LastIndex(line, ":"); idx >= 0 {
		line = line[idx+1:]
	}
	if line == "" || line == "/" {
		return ContainerRef{}, false
	}

	var ref ContainerRef
	// systemd 驱动：运行时 scope 命名。
	if m := reV2ContainerScope.FindStringSubmatch(line); m != nil {
		ref.Runtime = runtimeName(m[1])
		ref.ID = m[2]
	} else if m := reV1PathContainer.FindStringSubmatch(line); m != nil {
		ref.ID = m[1]
		if strings.Contains(line, "/docker") {
			ref.Runtime = "docker"
		}
	} else if m := reAnyContainerID.FindStringSubmatch(line); m != nil {
		// 兜底：仅当路径明确处于容器运行时目录树时才采信，
		// 避免把宿主进程的偶发 64-hex 路径误判为容器。
		if strings.Contains(line, "kubepods") || strings.Contains(line, "/docker/") ||
			strings.Contains(line, "cri-containerd") || strings.Contains(line, "crio") {
			ref.ID = m[1]
		} else {
			return ContainerRef{}, false
		}
	} else {
		return ContainerRef{}, false
	}
	if m := rePodUID.FindStringSubmatch(line); m != nil {
		ref.PodUID = normalizePodUID(m[1])
	} else if m := reV1PodDir.FindStringSubmatch(line); m != nil {
		ref.PodUID = normalizePodUID(m[1])
	}
	if ref.ID == "" {
		return ContainerRef{}, false
	}
	return ref, true
}

// normalizePodUID 把 cgroup 路径里被 systemd 驱动转义的下划线还原为连字符
// （pod UID 是 uuid，只含 hex 与连字符，路径中的 _ 必为转义产物）。
func normalizePodUID(uid string) string {
	return strings.ReplaceAll(uid, "_", "-")
}

func runtimeName(scope string) string {
	switch scope {
	case "cri-containerd":
		return "containerd"
	case "crio":
		return "crio"
	case "docker":
		return "docker"
	default:
		return ""
	}
}

// ReadCgroupPath 读取 /proc/<pid>/cgroup 的主层级行（v2 取 "0::" 行；
// v1 取第一行）。reader 可注入以便单测。
func ReadCgroupPath(reader func(uint32) (string, error), pid uint32) (string, error) {
	text, err := reader(pid)
	if err != nil {
		return "", err
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	var v2 string
	first := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.Contains(line, "::") && v2 == "" {
			v2 = line
		}
		if first == "" {
			first = line
		}
	}
	if v2 != "" {
		return v2, nil
	}
	if first == "" {
		return "", errNoCgroupEntry
	}
	return first, nil
}

type sentinelErr struct{ msg string }

func (e sentinelErr) Error() string { return e.msg }

var errNoCgroupEntry = sentinelErr{"no cgroup entry"}

// ReadProcCgroup 是默认 reader：读 /proc/<pid>/cgroup 全文。
func ReadProcCgroup(pid uint32) (string, error) {
	b, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/cgroup")
	if err != nil {
		return "", err
	}
	return string(b), nil
}
