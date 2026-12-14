package httpreport

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tuxbuddy/manage-agent/internal/metrics"
)

// TestClientEndpointsRegisteredInCPOp 把「新增端点必须先在 metrics.CPOp
// 登记」这条文档纪律变成门禁：扫本包源码里的 /api/v1/agents/ 路径字面量，
// 任一在 CPOp 下仍折叠成 other 即判红（否则该通道的请求次数/耗时只能混在
// op="other" 里，无法按通道告警）。
func TestClientEndpointsRegisteredInCPOp(t *testing.T) {
	// 拼接写法：避免本文件里的正则字面量被自己扫到。
	pathRe := regexp.MustCompile(`"/api/v1` + `/agents/[^"]*"`)
	// 故意不登记的路径在这里列明原因，避免后来者误删。
	skip := map[string]string{
		"/api/v1/agents/": "注册客户端的 base 前缀，不是端点",
	}
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	checked := 0
	for _, de := range files {
		name := de.Name()
		if de.IsDir() || !strings.HasSuffix(name, ".go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(".", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, m := range pathRe.FindAllString(string(raw), -1) {
			path := strings.Trim(m, `"`)
			path = strings.ReplaceAll(path, "%d", "1")
			path = strings.ReplaceAll(path, "%s", "x")
			if _, ok := skip[path]; ok {
				continue
			}
			checked++
			if metrics.CPOp("GET", path) == "other" &&
				metrics.CPOp("POST", path) == "other" {
				t.Errorf("path %s 未在 metrics.CPOp 登记（GET/POST 都折叠成 other）：新增端点必须先登记，见 docs/metrics.md", path)
			}
		}
	}
	if checked < 10 {
		t.Fatalf("只扫到 %d 条路径字面量，扫描本身可能失效", checked)
	}
}
