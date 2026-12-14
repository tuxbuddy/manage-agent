package k8sreport

// node.go k8s.node 的可选只读读取（manage-service#40）：
//
//   - 凭据只在节点侧：Bearer token 从凭据文件读取（典型为 ServiceAccount
//     token 挂载），请求发出后即丢弃——token 不进上报负载、不进日志、
//     不进控制面存储（判据 2「控制面不落管理员 kubeconfig」的节点侧前提）；
//   - 只发 GET（读 Node 对象），没有任何写方法——读边界由调用面保证；
//   - server 未配置 / 文件缺失 / 请求失败 → 结构化 unsupported（调用方
//     落 api_status=unsupported + 稳定 reason），不静默缺席。

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// nodeAPITimeout 单次 Node API 读取超时。
const nodeAPITimeout = 10 * time.Second

// maxNodeResponse 响应体读取上限（Node 对象通常 <100KB，防御异常端点）。
const maxNodeResponse = 1 << 20

// nodePathTemplate Node 对象路径模板（{node_name} 占位）；默认 K8s
// 标准路径，兼容指向 kube-apiserver 或任何同形只读端点。
const nodePathTemplate = "/api/v1/nodes/{node_name}"

// nodeAPIResponse 是 K8s Node 对象的只读观测子集（metadata + status）。
type nodeAPIResponse struct {
	Metadata struct {
		UID    string            `json:"uid"`
		Name   string            `json:"name"`
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Status struct {
		Phase    string            `json:"phase"`
		Capacity map[string]string `json:"capacity"`
		NodeInfo struct {
			KubeletVersion string `json:"kubeletVersion"`
		} `json:"nodeInfo"`
	} `json:"status"`
}

// fetchNode 读取 Node 对象并归一化为 NodeRecord（api_status=ok）。
func fetchNode(ctx context.Context, api config.K8sNodeAPIConfig,
	hostname string,
) (*NodeRecord, error) {
	name := strings.TrimSpace(api.NodeName)
	if name == "" {
		name = hostname
	}
	endpoint, err := nodeEndpoint(api.Server, name)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	// 凭据只在节点侧读取：token 读出即用即弃，绝不随负载回传。
	if tokenFile := strings.TrimSpace(api.TokenFile); tokenFile != "" {
		token, err := os.ReadFile(tokenFile)
		if err != nil {
			return nil, fmt.Errorf("read token file: %w", err)
		}
		if trimmed := strings.TrimSpace(string(token)); trimmed != "" {
			req.Header.Set("Authorization", "Bearer "+trimmed)
		}
	}
	client, err := nodeHTTPClient(api)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("node api status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxNodeResponse))
	if err != nil {
		return nil, err
	}
	var object nodeAPIResponse
	if err := json.Unmarshal(body, &object); err != nil {
		return nil, fmt.Errorf("decode node object: %w", err)
	}
	record := &NodeRecord{
		UID:            object.Metadata.UID,
		Name:           object.Metadata.Name,
		Labels:         object.Metadata.Labels,
		Phase:          object.Status.Phase,
		Capacity:       object.Status.Capacity,
		KubeletVersion: object.Status.NodeInfo.KubeletVersion,
		APIStatus:      "ok",
	}
	if record.Name == "" {
		record.Name = name
	}
	return record, nil
}

// nodeEndpoint 拼接只读端点（server 基址 + 标准 Node 路径）。
func nodeEndpoint(server, nodeName string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(server), "/")
	if base == "" {
		return "", fmt.Errorf("node api server is empty")
	}
	parsed, err := url.Parse(base)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("invalid node api server %q", server)
	}
	path := strings.ReplaceAll(nodePathTemplate, "{node_name}",
		url.PathEscape(nodeName))
	return base + path, nil
}

// nodeHTTPClient 构造只读 HTTP 客户端：https + ca_file 时装载自定义根，
// 其余用系统根（http 端点如旧 kubelet read-only port 直接可用）。
func nodeHTTPClient(api config.K8sNodeAPIConfig) (*http.Client, error) {
	transport := &http.Transport{}
	if caFile := strings.TrimSpace(api.CAFile); caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read ca file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca file %s contains no valid certificate", caFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: transport, Timeout: nodeAPITimeout}, nil
}

// hostname 系统主机名（节点名缺省值）。
func hostname() (string, error) {
	return os.Hostname()
}
