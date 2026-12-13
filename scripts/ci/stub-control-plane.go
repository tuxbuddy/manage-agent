// stub-control-plane 是发行版兼容矩阵冒烟（manage-agent#30）用的桩控制面。
//
// 它实现 agent HTTP 上报链路的最小面：
//   - POST /api/v1/agents/register          → 固定发放 agent_id/token；
//   - POST /api/v1/agents/{id}/heartbeat    → 200；
//   - POST /api/v1/agents/{id}/plugin-data  → 200（插件数据经 agent 转发到达）。
//
// 每受理一条请求就向 -marks 文件追加一行标记（REGISTER / HEARTBEAT /
// PLUGIN_DATA / ...），冒烟脚本轮询该文件断言「注册 → 心跳 → 插件数据」
// 全链路在目标发行版容器内打通。刻意不做鉴权与持久化：这是环境冒烟，
// 不是控制面实现。
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// timeNow 抽出时间来源便于测试；生产路径直接返回 time.Now()。
var timeNow = time.Now

var (
	marksPath string
	mu        sync.Mutex
)

// mark 追加一行标记（带时间戳）；写失败直接 panic —— 冒烟环境的可观测性
// 比优雅降级重要，写不了标记的桩等于瞎跑。
func mark(kind string) {
	mu.Lock()
	defer mu.Unlock()
	f, err := os.OpenFile(marksPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Fatalf("open marks file %s: %v", marksPath, err)
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", kind, stamp())
}

func stamp() string {
	return timeNow().Format("15:04:05.000")
}

func main() {
	addr := flag.String("addr", "127.0.0.1:18080", "listen address")
	flag.StringVar(&marksPath, "marks", "/smoke/work/marks.log", "marks file path")
	flag.Parse()

	if err := os.MkdirAll(dirOf(marksPath), 0o755); err != nil {
		log.Fatalf("mkdir marks dir: %v", err)
	}

	http.HandleFunc("POST /api/v1/agents/register", func(w http.ResponseWriter, r *http.Request) {
		// 固定发放 agent_id=101 与 token：agent 侧只要求非零 id + 非空 token。
		// 响应走控制面统一信封（{code,message,data}），data 才是 RegisterResult。
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"message":"ok","data":{"agent":{"id":101},"agent_token":"smoke-agent-token"}}`))
		mark("REGISTER")
	})
	http.HandleFunc("POST /api/v1/agents/{id}/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		mark("HEARTBEAT")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"message":"ok"}`))
	})
	http.HandleFunc("POST /api/v1/agents/{id}/plugin-data", func(w http.ResponseWriter, r *http.Request) {
		mark("PLUGIN_DATA")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"message":"ok"}`))
	})
	// 其余一切端点（命令任务轮询、仓库配置等）统一 200 空 JSON，
	// 让 agent 的轮询循环安静跑完冒烟窗口。
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/v1/agents/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
		mark("OTHER " + r.URL.Path)
	})

	log.Printf("stub control plane listening on %s, marks=%s", *addr, marksPath)
	if err := http.ListenAndServe(*addr, nil); err != nil {
		log.Fatalf("listen: %v", err)
	}
}

func dirOf(path string) string {
	if idx := strings.LastIndex(path, "/"); idx > 0 {
		return path[:idx]
	}
	return "."
}
