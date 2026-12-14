// Package k8sreport 节点侧 K8s 元数据采集与上报（manage-service#40）：
//
//   - container.instance：本地 CRI socket 只读列举（ListPodSandbox /
//     ListContainers，与 kubelet 同款调用面）——凭据就是本机 socket，
//     不需要任何集群凭据；
//   - k8s.node：可选 Node API 只读读取（Bearer token 来自节点侧凭据文件，
//     典型为 ServiceAccount token 挂载）；未配置/读取失败一律结构化
//     unsupported（api_status + reason），不静默缺席；
//   - 上报负载只含资源元数据与状态，**绝不携带任何凭据字段**（token /
//     kubeconfig / 证书不进负载——控制面因此不可能落管理员 kubeconfig，
//     manage-service#40 判据 2）。
//
// 降级口径与 sensor 的 cri.status 一致：逐项判定（容器 / 节点），坏一项
// 不影响另一项；全部失败也有结构化状态行可查。
package k8sreport

import (
	"context"
	"encoding/json"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// 节点 API 读取状态（结构化 unsupported 的 reason 稳定码）。
const (
	ReasonNotConfigured  = "node_api_not_configured"
	ReasonFetchFailed    = "node_api_fetch_failed"
	ReasonSocketNotFound = "cri_socket_not_found"
	ReasonCRIUnavailable = "cri_unavailable"
)

// NodeRecord 是 k8s.node 的上报视图（资源元数据；无凭据字段）。
type NodeRecord struct {
	// UID 是 K8s Node 对象 uid（集群内稳定身份）；未配置/未读到为空，
	// 控制面按 agent uuid 桥接稳定 id。
	UID    string            `json:"uid,omitempty"`
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
	// Phase 是 Node.status.phase（Ready/NotReady/Unknown）；未读到为空。
	Phase string `json:"phase,omitempty"`
	// KubeletVersion / Capacity 来自 Node.status（只读观测）。
	KubeletVersion string            `json:"kubelet_version,omitempty"`
	Capacity       map[string]string `json:"capacity,omitempty"`
	// APIStatus ∈ ok / unsupported；unsupported 时 APIReason 给稳定原因码。
	APIStatus string `json:"api_status"`
	APIReason string `json:"api_reason,omitempty"`
}

// ContainerRecord 是 container.instance 的上报视图（CRI 只读列举）。
type ContainerRecord struct {
	// ID 是 CRI container id（运行时生成，容器生命周期内稳定）。
	ID    string `json:"id"`
	Name  string `json:"name"`
	Image string `json:"image,omitempty"`
	State string `json:"state,omitempty"`
	// Pod 关联（CRI sandbox 元数据）：namespace / pod 名与 uid 是
	// container → pod → node 关联链的中间层。
	Namespace string `json:"namespace,omitempty"`
	PodName   string `json:"pod_name,omitempty"`
	PodUID    string `json:"pod_uid,omitempty"`
	SandboxID string `json:"sandbox_id,omitempty"`
	// Labels 是容器/sandbox 标签（io.kubernetes.* 等，只读观测）。
	Labels    map[string]string `json:"labels,omitempty"`
	CreatedAt string            `json:"created_at,omitempty"`
}

// Status 逐项降级状态（结构化 unsupported，不静默缺席）。
type Status struct {
	ContainersSupported bool   `json:"containers_supported"`
	ContainersReason    string `json:"containers_reason,omitempty"`
	NodeSupported       bool   `json:"node_supported"`
	NodeReason          string `json:"node_reason,omitempty"`
}

// Report 是一次上报负载（与控制面 POST /agents/:id/k8s-resources 同构）。
// 序列化后不得出现任何凭据字段（判据 2，payload 测试锁死）。
type Report struct {
	CollectedAt time.Time         `json:"collected_at"`
	Node        *NodeRecord       `json:"node,omitempty"`
	Containers  []ContainerRecord `json:"containers"`
	Status      Status            `json:"status"`
}

// Collect 采集一次快照：CRI 容器列举 + 可选 Node API 读取。逐项降级，
// 永远返回可上报的 Report（失败进 Status.reason，不返回 error——采集面
// 没有「整轮失败」概念，只有「某项 unsupported」）。
func Collect(ctx context.Context, cfg config.K8sConfig) Report {
	report := Report{
		CollectedAt: time.Now().UTC(),
		Containers:  []ContainerRecord{},
	}
	host, err := hostname()
	if err != nil || host == "" {
		host = "unknown-host"
	}
	report.Node, report.Status.NodeSupported, report.Status.NodeReason =
		collectNode(ctx, cfg.NodeAPI, host)
	containers, supported, reason := collectContainers(ctx, cfg)
	// 失败路径返回 nil：负载形态恒为数组（控制面解析稳定）。
	if containers == nil {
		containers = []ContainerRecord{}
	}
	report.Containers = containers
	report.Status.ContainersSupported = supported
	report.Status.ContainersReason = reason
	return report
}

// collectContainers CRI 只读列举 → container.instance 记录。
func collectContainers(ctx context.Context, cfg config.K8sConfig,
) ([]ContainerRecord, bool, string) {
	socket := cfg.CRISocket
	if socket == "" {
		socket = DetectSocket(nil)
	}
	if socket == "" {
		return nil, false, ReasonSocketNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, criTimeout)
	defer cancel()
	records, err := listContainers(ctx, socket)
	if err != nil {
		return nil, false, ReasonCRIUnavailable
	}
	return records, true, ""
}

// collectNode 可选 Node API 只读读取；未配置/失败 → 结构化 unsupported
// （节点身份退化为 hostname，APIStatus=unsupported + 稳定 reason）。
func collectNode(ctx context.Context, api config.K8sNodeAPIConfig,
	hostname string,
) (*NodeRecord, bool, string) {
	record := &NodeRecord{
		Name:      hostname,
		APIStatus: "unsupported",
	}
	if api.Server == "" {
		record.APIReason = ReasonNotConfigured
		return record, false, ReasonNotConfigured
	}
	ctx, cancel := context.WithTimeout(ctx, nodeAPITimeout)
	defer cancel()
	node, err := fetchNode(ctx, api, hostname)
	if err != nil {
		record.APIReason = ReasonFetchFailed
		return record, false, ReasonFetchFailed
	}
	return node, true, ""
}

// MarshalReport 上报负载序列化（测试与上报链路共用同一出口，保证
// 「负载无凭据字段」的断言覆盖真实发送形态）。
func MarshalReport(report Report) (json.RawMessage, error) {
	return json.Marshal(report)
}
