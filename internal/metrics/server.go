package metrics

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/oekit/logx"
	ekitmetrics "github.com/oekit/metrics"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Server 是本地 /metrics 抓取端点。
type Server struct {
	srv *http.Server
	ln  net.Listener
}

// Addr 返回实际监听地址（配置 :0 时用于测试取回随机端口）。
func (s *Server) Addr() string {
	return s.ln.Addr().String()
}

// Shutdown 优雅关闭（先停止接收新抓取，在途抓取完成后退出）。
func (s *Server) Shutdown(ctx context.Context) error {
	return s.srv.Shutdown(ctx)
}

// StartServer 启动 Prometheus 抓取端点：只暴露一个只读 /metrics 路径，
// 其余一律 404。缺省由配置限定在回环地址；bind 失败返回 error，由调用方
// 降级为日志（指标面不可用不能影响 agent 主职责）。
func StartServer(addr, path string, log logx.Logger) (*Server, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, fmt.Errorf("metrics listen address is empty")
	}
	if path == "" {
		path = "/metrics"
	}
	if !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("metrics path must start with /: %q", path)
	}
	mux := http.NewServeMux()
	mux.Handle(path, promhttp.HandlerFor(ekitmetrics.Registry, promhttp.HandlerOpts{
		EnableOpenMetrics: true,
	}))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	s := &Server{srv: srv, ln: ln}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed && log != nil {
			log.Warn("metrics endpoint stopped", logx.ErrKey, err)
		}
	}()
	return s, nil
}
