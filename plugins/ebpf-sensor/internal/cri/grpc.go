package cri

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// grpcLister 是 Lister 的生产实现（本地 CRI socket gRPC）。
// CRI 接口按容器运行时承诺向后兼容（kubelet 同款调用面）。
type grpcLister struct {
	conn   *grpc.ClientConn
	client runtimeapi.RuntimeServiceClient
}

// Dial 连接本地 CRI socket（unix）。NewClient 是惰性连接——真实错误由
// 首次 RPC 暴露，由 Resolver 的刷新路径按短 TTL 重试处理。
func Dial(socket string, timeout time.Duration) (Lister, func(), error) {
	_ = timeout // 惰性连接：无阻塞拨号；保留参数以约定语义
	target := "unix://" + socket
	conn, err := grpc.NewClient(target,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("cri dial %s: %w", target, err)
	}
	return &grpcLister{conn: conn, client: runtimeapi.NewRuntimeServiceClient(conn)},
		func() { _ = conn.Close() }, nil
}

// ListPods 实现 Lister。
func (g *grpcLister) ListPods(ctx context.Context) (map[string][3]string, error) {
	resp, err := g.client.ListPodSandbox(ctx, &runtimeapi.ListPodSandboxRequest{})
	if err != nil {
		return nil, err
	}
	out := make(map[string][3]string, len(resp.Items))
	for _, s := range resp.Items {
		meta := s.GetMetadata()
		out[s.GetId()] = [3]string{meta.GetNamespace(), meta.GetName(), meta.GetUid()}
	}
	return out, nil
}

// ListContainers 实现 Lister。
func (g *grpcLister) ListContainers(ctx context.Context) (map[string][2]string, error) {
	resp, err := g.client.ListContainers(ctx, &runtimeapi.ListContainersRequest{})
	if err != nil {
		return nil, err
	}
	out := make(map[string][2]string, len(resp.GetContainers()))
	for _, c := range resp.GetContainers() {
		meta := c.GetMetadata()
		out[c.GetId()] = [2]string{c.GetPodSandboxId(), meta.GetName()}
	}
	return out, nil
}
