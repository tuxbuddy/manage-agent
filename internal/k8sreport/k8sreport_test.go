package k8sreport

// k8sreport_test.go 节点侧 K8s 元数据采集测试（manage-service#40）：
//   - fake CRI（unix socket gRPC）：container → sandbox → pod 关联全链；
//   - fake Node API（httptest + 凭据文件）：uid/labels/capacity 归一化，
//     未配置/失败 → 结构化 unsupported；
//   - 判据 2（节点侧）：上报负载序列化后不含任何凭据字段。

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/tuxbuddy/manage-agent/internal/config"
)

// fakeRuntimeService 假 CRI RuntimeService（只实现列举面）。
type fakeRuntimeService struct {
	runtimeapi.UnimplementedRuntimeServiceServer
	containers []*runtimeapi.Container
	sandboxes  []*runtimeapi.PodSandbox
}

func (f *fakeRuntimeService) ListContainers(_ context.Context,
	_ *runtimeapi.ListContainersRequest,
) (*runtimeapi.ListContainersResponse, error) {
	return &runtimeapi.ListContainersResponse{Containers: f.containers}, nil
}

func (f *fakeRuntimeService) ListPodSandbox(_ context.Context,
	_ *runtimeapi.ListPodSandboxRequest,
) (*runtimeapi.ListPodSandboxResponse, error) {
	return &runtimeapi.ListPodSandboxResponse{Items: f.sandboxes}, nil
}

// startFakeCRI 起一个 unix socket 上的假 CRI 服务，返回 socket 路径。
func startFakeCRI(t *testing.T) (string, *fakeRuntimeService) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "cri.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	fake := &fakeRuntimeService{
		sandboxes: []*runtimeapi.PodSandbox{
			{
				Id: "sandbox-1",
				Metadata: &runtimeapi.PodSandboxMetadata{
					Name: "web-7f9", Namespace: "prod", Uid: "pod-uid-1",
				},
				Labels: map[string]string{"io.kubernetes.pod.name": "web-7f9"},
			},
		},
		containers: []*runtimeapi.Container{
			{
				Id:           "container-aaa",
				Metadata:     &runtimeapi.ContainerMetadata{Name: "nginx"},
				Image:        &runtimeapi.ImageSpec{Image: "nginx:1.25"},
				State:        runtimeapi.ContainerState_CONTAINER_RUNNING,
				PodSandboxId: "sandbox-1",
				Labels:       map[string]string{"io.kubernetes.container.name": "nginx"},
				CreatedAt:    1700000000000, // 毫秒
			},
			{
				Id:           "container-bbb",
				Metadata:     &runtimeapi.ContainerMetadata{Name: "sidecar"},
				Image:        &runtimeapi.ImageSpec{Image: "sidecar:v1"},
				State:        runtimeapi.ContainerState_CONTAINER_EXITED,
				PodSandboxId: "missing-sandbox", // 运行时竞态：sandbox 已回收
				CreatedAt:    0,
			},
		},
	}
	server := grpc.NewServer()
	runtimeapi.RegisterRuntimeServiceServer(server, fake)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return sock, fake
}

func TestCollectContainersViaFakeCRI(t *testing.T) {
	sock, _ := startFakeCRI(t)
	report := Collect(context.Background(), config.K8sConfig{
		Enabled: true, CRISocket: sock,
		NodeAPI: config.K8sNodeAPIConfig{}, // node API 未配置
	})
	if !report.Status.ContainersSupported {
		t.Fatalf("containers should be supported: %+v", report.Status)
	}
	if len(report.Containers) != 2 {
		t.Fatalf("containers = %d, want 2", len(report.Containers))
	}
	first := report.Containers[0]
	if first.ID != "container-aaa" || first.Name != "nginx" ||
		first.Image != "nginx:1.25" || first.State != "running" {
		t.Fatalf("container = %+v", first)
	}
	// container → sandbox → pod 关联链（namespace / pod 名 / uid）。
	if first.Namespace != "prod" || first.PodName != "web-7f9" ||
		first.PodUID != "pod-uid-1" || first.SandboxID != "sandbox-1" {
		t.Fatalf("pod correlation = %+v", first)
	}
	if first.CreatedAt != "2023-11-14T22:13:20Z" {
		t.Fatalf("created_at = %q", first.CreatedAt)
	}
	// sandbox 已回收的容器：关联字段留空但记录仍在（诚实降级）。
	second := report.Containers[1]
	if second.ID != "container-bbb" || second.Namespace != "" || second.PodUID != "" {
		t.Fatalf("orphan container = %+v", second)
	}
	// 节点侧未配置 Node API → 结构化 unsupported（不缺席）。
	if report.Status.NodeSupported || report.Node == nil ||
		report.Node.APIStatus != "unsupported" ||
		report.Node.APIReason != ReasonNotConfigured {
		t.Fatalf("node = %+v status = %+v", report.Node, report.Status)
	}
}

func TestCollectContainersNoSocket(t *testing.T) {
	// 显式指向不存在的 socket：结构化 cri_unavailable（而非整轮失败）。
	report := Collect(context.Background(), config.K8sConfig{
		Enabled: true, CRISocket: filepath.Join(t.TempDir(), "absent.sock"),
	})
	if report.Status.ContainersSupported ||
		report.Status.ContainersReason != ReasonCRIUnavailable {
		t.Fatalf("status = %+v", report.Status)
	}
	if report.Containers == nil {
		t.Fatal("containers 应为空切片而非 nil（负载形态稳定）")
	}
}

// TestDetectSocketCandidates 探测表按序取第一个存在的 socket。
func TestDetectSocketCandidates(t *testing.T) {
	calls := []string{}
	stat := func(path string) (os.FileInfo, error) {
		calls = append(calls, path)
		if path == "/run/crio/crio.sock" {
			return fakeFileInfo{}, nil
		}
		return nil, os.ErrNotExist
	}
	got := DetectSocket(stat)
	if got != "/run/crio/crio.sock" {
		t.Fatalf("DetectSocket = %q", got)
	}
	if len(calls) != 3 {
		t.Fatalf("candidates probed = %d, want 3", len(calls))
	}
	if got := DetectSocket(func(string) (os.FileInfo, error) {
		return nil, os.ErrNotExist
	}); got != "" {
		t.Fatalf("no socket should yield empty, got %q", got)
	}
}

// fakeFileInfo 最小 os.FileInfo 假件（存在性判定用）。
type fakeFileInfo struct{ os.FileInfo }

func (fakeFileInfo) IsDir() bool { return false }

// ---------------------------------------------------------------------------
// Node API（凭据文件 + 只读 GET）
// ---------------------------------------------------------------------------

// pathRecorder 并发安全的请求路径记录（handler goroutine 写、测试读）。
type pathRecorder struct {
	mu    sync.Mutex
	paths []string
}

func (p *pathRecorder) add(path string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.paths = append(p.paths, path)
}

func (p *pathRecorder) all() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string{}, p.paths...)
}

// startFakeNodeAPI 起假 Node API：断言路径与 Bearer token，返回 Node JSON。
func startFakeNodeAPI(t *testing.T, wantToken string) (*httptest.Server, *pathRecorder) {
	t.Helper()
	recorder := &pathRecorder{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,
		r *http.Request,
	) {
		recorder.add(r.URL.Path)
		if wantToken != "" {
			if got := r.Header.Get("Authorization"); got != "Bearer "+wantToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(`{
			"metadata": {"uid": "node-uid-42", "name": "node-1",
				"labels": {"kubernetes.io/hostname": "node-1", "zone": "az-a"}},
			"status": {"phase": "Ready", "capacity": {"cpu": "8", "memory": "32Gi"},
				"nodeInfo": {"kubeletVersion": "v1.31.0"}}
		}`))
	}))
	t.Cleanup(server.Close)
	return server, recorder
}

func TestCollectNodeAPIWithCredentialFile(t *testing.T) {
	token := "sa-token-secret-value"
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	server, recorder := startFakeNodeAPI(t, token)
	report := Collect(context.Background(), config.K8sConfig{
		Enabled:   true,
		CRISocket: filepath.Join(t.TempDir(), "absent.sock"),
		NodeAPI: config.K8sNodeAPIConfig{
			Server: server.URL, TokenFile: tokenFile, NodeName: "node-1",
		},
	})
	if !report.Status.NodeSupported || report.Node.APIStatus != "ok" {
		t.Fatalf("node = %+v status = %+v", report.Node, report.Status)
	}
	if report.Node.UID != "node-uid-42" || report.Node.Phase != "Ready" ||
		report.Node.KubeletVersion != "v1.31.0" ||
		report.Node.Labels["kubernetes.io/hostname"] != "node-1" ||
		report.Node.Capacity["cpu"] != "8" {
		t.Fatalf("node record = %+v", report.Node)
	}
	if got := recorder.all(); len(got) != 1 || got[0] != "/api/v1/nodes/node-1" {
		t.Fatalf("request paths = %v", got)
	}
	// 判据 2（节点侧）：凭据只在请求头出现一次，绝不进上报负载。
	raw, err := MarshalReport(report)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), token) {
		t.Fatalf("上报负载泄漏 token: %s", raw)
	}
	for _, forbidden := range []string{"token", "credential", "kubeconfig", "secret"} {
		if strings.Contains(strings.ToLower(string(raw)), `"`+forbidden) {
			t.Fatalf("上报负载出现凭据字段 %q: %s", forbidden, raw)
		}
	}
}

func TestCollectNodeAPIUnconfigured(t *testing.T) {
	report := Collect(context.Background(), config.K8sConfig{Enabled: true})
	if report.Status.NodeSupported ||
		report.Node.APIReason != ReasonNotConfigured {
		t.Fatalf("unconfigured node api = %+v", report.Node)
	}
	// hostname 兜底：节点记录仍在（结构化 unsupported，不缺席）。
	if report.Node.Name == "" {
		t.Fatal("node name should fall back to hostname")
	}
}

func TestCollectNodeAPIFetchFailed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,
		_ *http.Request,
	) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	report := Collect(context.Background(), config.K8sConfig{
		Enabled: true,
		NodeAPI: config.K8sNodeAPIConfig{Server: server.URL},
	})
	if report.Status.NodeSupported ||
		report.Node.APIReason != ReasonFetchFailed {
		t.Fatalf("failed fetch = %+v status = %+v", report.Node, report.Status)
	}
}

func TestNodeEndpointValidation(t *testing.T) {
	if _, err := nodeEndpoint("not-a-url", "n1"); err == nil {
		t.Fatal("invalid server should be rejected")
	}
	endpoint, err := nodeEndpoint("https://127.0.0.1:6443/", "my node")
	if err != nil {
		t.Fatalf("endpoint: %v", err)
	}
	if endpoint != "https://127.0.0.1:6443/api/v1/nodes/my%20node" {
		t.Fatalf("endpoint = %q", endpoint)
	}
}

// TestCollectReportShape 上报负载的稳定形态（控制面契约）。
func TestCollectReportShape(t *testing.T) {
	report := Collect(context.Background(), config.K8sConfig{
		Enabled: true, CRISocket: filepath.Join(t.TempDir(), "absent.sock"),
	})
	raw, err := MarshalReport(report)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("payload: %v", err)
	}
	for _, key := range []string{"collected_at", "node", "containers", "status"} {
		if _, ok := payload[key]; !ok {
			t.Fatalf("payload missing %q: %s", key, raw)
		}
	}
	var status Status
	if err := json.Unmarshal(payload["status"], &status); err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.ContainersReason != ReasonCRIUnavailable {
		t.Fatalf("status = %+v", status)
	}
}
