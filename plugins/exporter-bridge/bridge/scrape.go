package bridge

import (
	"context"
	"fmt"
	"io"
	"net/http"
)

// Fetch 是抓取客户端：GET url，有界 body 读取（上限 maxBody，超限报错），
// 超时由 client.Timeout 与 ctx 共同约束。
// 所有目标都已通过回环校验（endpoint 型 ValidateLoopbackURL / exec 型
// ValidateListenArgs + 固定 http://127.0.0.1:<port>），客户端不做重定向跟随
// 之外的对外访问。
func Fetch(ctx context.Context, client *http.Client, url string, maxBody int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build request %s: %w", url, err)
	}
	// 与 Prometheus 抓取一致的格式协商；上游 exporter 返回文本暴露格式。
	req.Header.Set("Accept", "text/plain;version=0.0.4;q=0.9,*/*;q=0.1")
	req.Header.Set("User-Agent", "manage-agent-exporter-bridge/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("scrape %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("scrape %s: status %d", url, resp.StatusCode)
	}
	if resp.ContentLength > maxBody {
		return nil, fmt.Errorf("scrape %s: response %d bytes > limit %d", url, resp.ContentLength, maxBody)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("scrape %s: read body: %w", url, err)
	}
	if int64(len(body)) > maxBody {
		return nil, fmt.Errorf("scrape %s: response exceeds limit %d bytes (bounded read)", url, maxBody)
	}
	return body, nil
}
