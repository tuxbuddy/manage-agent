package k8sreport

// cri.go 本地 CRI 只读列举（container.instance 数据源，manage-service#40）。
//
// 与 manage-plugins/ebpf-sensor/internal/cri 同一契约（该包在插件模块 internal 下，
// 主模块不可 import，这里按同款调用面独立实现）：
//   - 只发只读 RPC：ListPodSandbox / ListContainers（kubelet 同款调用面，
//     CRI 接口按运行时承诺向后兼容）；
//   - socket 缺失/不可达 = 结构化 unsupported（cri_socket_not_found /
//     cri_unavailable），不报错中断整轮采集；
//   - 连接惰性建立（grpc.NewClient），真实错误由 RPC 暴露。

import (
	"context"
	"os"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// criTimeout 单次 CRI 列举超时（本机 unix socket，正常毫秒级）。
const criTimeout = 10 * time.Second

// socketCandidates 是常见 CRI socket 路径（与 sensor internal/cri 同表）。
var socketCandidates = []string{
	"/run/containerd/containerd.sock",
	"/var/run/containerd/containerd.sock",
	"/run/crio/crio.sock",
	"/var/run/crio/crio.sock",
	"/run/k3s/containerd/containerd.sock",
}

// DetectSocket 返回第一个存在的 CRI socket 路径；无则空串（非容器环境
// 整体降级为 unsupported，不报错）。stat 可注入以便单测。
func DetectSocket(stat func(string) (os.FileInfo, error)) string {
	if stat == nil {
		stat = os.Stat
	}
	for _, candidate := range socketCandidates {
		if fi, err := stat(candidate); err == nil && fi != nil && !fi.IsDir() {
			return candidate
		}
	}
	return ""
}

// criClient 按 socket 复用惰性 CRI 连接（#122）：非容器节点每轮采集重建
// grpc.NewClient 是纯浪费；连接进程级复用（grpc.ClientConn 自带断线重连，
// 运行时重启后自动恢复）。socket 变化（如测试注入）时关闭旧连接。
var (
	criMu         sync.Mutex
	criConn       *grpc.ClientConn
	criConnSocket string
)

func criClient(socket string) (runtimeapi.RuntimeServiceClient, error) {
	criMu.Lock()
	defer criMu.Unlock()
	if criConn != nil && criConnSocket == socket {
		return runtimeapi.NewRuntimeServiceClient(criConn), nil
	}
	if criConn != nil {
		_ = criConn.Close()
		criConn = nil
	}
	conn, err := grpc.NewClient("unix://"+socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		return nil, err
	}
	criConn = conn
	criConnSocket = socket
	return runtimeapi.NewRuntimeServiceClient(conn), nil
}

// listContainers 列举 pod sandbox 与容器并做关联：container → sandbox →
// pod（namespace / 名字 / uid 来自 sandbox 元数据与标签）。连接惰性建立
// 且按 socket 复用，真实错误由 RPC 暴露。
func listContainers(ctx context.Context, socket string) ([]ContainerRecord, error) {
	client, err := criClient(socket)
	if err != nil {
		return nil, err
	}

	sandboxResp, err := client.ListPodSandbox(ctx, &runtimeapi.ListPodSandboxRequest{})
	if err != nil {
		return nil, err
	}
	sandboxes := make(map[string]*runtimeapi.PodSandbox, len(sandboxResp.GetItems()))
	for _, sandbox := range sandboxResp.GetItems() {
		sandboxes[sandbox.GetId()] = sandbox
	}

	containerResp, err := client.ListContainers(ctx, &runtimeapi.ListContainersRequest{})
	if err != nil {
		return nil, err
	}
	records := make([]ContainerRecord, 0, len(containerResp.GetContainers()))
	for _, container := range containerResp.GetContainers() {
		record := ContainerRecord{
			ID:        container.GetId(),
			Name:      container.GetMetadata().GetName(),
			Image:     container.GetImage().GetImage(),
			State:     containerStateName(container.GetState()),
			SandboxID: container.GetPodSandboxId(),
			Labels:    container.GetLabels(),
			CreatedAt: formatUnix(container.GetCreatedAt()),
		}
		if sandbox, ok := sandboxes[record.SandboxID]; ok {
			record.Namespace = sandbox.GetMetadata().GetNamespace()
			record.PodName = sandbox.GetMetadata().GetName()
			record.PodUID = sandbox.GetMetadata().GetUid()
			// sandbox 标签补全（io.kubernetes.pod.* 是 CRI 约定标签；
			// 元数据缺失的旧运行时靠标签兜底）。
			if record.Namespace == "" {
				record.Namespace = sandbox.GetLabels()["io.kubernetes.pod.namespace"]
			}
			if record.PodName == "" {
				record.PodName = sandbox.GetLabels()["io.kubernetes.pod.name"]
			}
			if record.PodUID == "" {
				record.PodUID = sandbox.GetLabels()["io.kubernetes.pod.uid"]
			}
			if record.Labels == nil {
				record.Labels = map[string]string{}
			}
			for key, value := range sandbox.GetLabels() {
				record.Labels["sandbox."+key] = value
			}
		}
		records = append(records, record)
	}
	return records, nil
}

// containerStateName CRI 容器状态 → 稳定小写名。
func containerStateName(state runtimeapi.ContainerState) string {
	switch state {
	case runtimeapi.ContainerState_CONTAINER_CREATED:
		return "created"
	case runtimeapi.ContainerState_CONTAINER_RUNNING:
		return "running"
	case runtimeapi.ContainerState_CONTAINER_EXITED:
		return "exited"
	case runtimeapi.ContainerState_CONTAINER_UNKNOWN:
		return "unknown"
	default:
		return ""
	}
}

// formatUnix 毫秒时间戳 → RFC3339（0/缺省返回空串）。
func formatUnix(millis int64) string {
	if millis <= 0 {
		return ""
	}
	return time.UnixMilli(millis).UTC().Format(time.RFC3339)
}
