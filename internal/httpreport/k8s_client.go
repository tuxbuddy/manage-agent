package httpreport

// k8s_client.go K8s 元数据上报客户端（manage-service#40）：与
// inventory/metrics 同构的 agent 面 POST（X-Agent-Token 鉴权，控制面
// agent 专用监听器消费）。负载只含资源元数据（无凭据字段）。

import (
	"context"
	"fmt"
	"net/http"

	"github.com/tuxbuddy/manage-agent/internal/k8sreport"
)

// ReportK8sResources 上报一次 K8s 元数据快照（替换语义：控制面按
// agent 覆盖其 k8s.node / container.instance 资源行）。
func (c *Client) ReportK8sResources(ctx context.Context, agentID uint64,
	report k8sreport.Report,
) error {
	path := fmt.Sprintf("/api/v1/agents/%d/k8s-resources", agentID)
	return c.call(ctx, http.MethodPost, path, report, nil, nil)
}
