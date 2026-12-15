// helper 是桥接测试用的最小 exporter 子进程替身（仅标准库；测试里用
// `go build` 编译为独立二进制再 exec，自包含、不依赖预编译产物）。
//
// 用法：
//
//		helper -addr 127.0.0.1:PORT [-metrics-file PATH] [-term-file PATH]
//
//	  - /metrics 每次请求读取 -metrics-file 内容返回（缺省固定样例），
//	    便于在进程重启间更换响应体；
//	  - 收到 SIGTERM 时向 -term-file 写入 "graceful" 后退出 0（优雅退出
//	    断言用）。
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:0", "listen address")
	// 上游 exporter 风格的监听声明 flag（底座强制校验它）；helper 实际绑定
	// 仍以 -addr 为准，两个值在测试里保持一致。
	_ = flag.String("web.listen-address", "", "(accepted for realism; actual bind is -addr)")
	metricsFile := flag.String("metrics-file", "", "path to /metrics body (read per request)")
	termFile := flag.String("term-file", "", "write 'graceful' marker on SIGTERM")
	flag.Parse()

	if *termFile != "" {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGTERM)
		go func() {
			<-ch
			_ = os.WriteFile(*termFile, []byte("graceful"), 0o644)
			os.Exit(0)
		}()
	}

	body := []byte("helper_metric_total 1\n")
	h := func(w http.ResponseWriter, _ *http.Request) {
		if *metricsFile != "" {
			if b, err := os.ReadFile(*metricsFile); err == nil {
				body = b
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write(body)
	}
	http.HandleFunc("/metrics", h)
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(1)
	}
	fmt.Printf("READY %s\n", ln.Addr())
	_ = http.Serve(ln, nil)
}
