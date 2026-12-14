package httpreport

import (
	"context"
	"fmt"
	"net/http"
)

// TopKEntry 是进程级 Top-K 的单个进程条目，字段与控制面
// manage-service internal/app/toptelemetry 的 Entry 契约逐字段对齐
// （pid / comm / value；container 由控制面维度白名单之一，节点侧
// /proc 采集面拿不到容器归属 ⇒ 省略）。
type TopKEntry struct {
	PID   uint32  `json:"pid"`
	Comm  string  `json:"comm"`
	Value float64 `json:"value"`
}

// TopKSnapshot 是一次进程级 Top-K 快照（上报契约）。
//
// Metric 必须带控制面保留前缀 topk.（否则控制面 400 拒收）；
// 控制面按 Value 降序截断到 K 并做序列基数闸门，节点侧不固化排名。
type TopKSnapshot struct {
	Metric  string      `json:"metric"`
	TS      int64       `json:"ts,omitempty"`
	Entries []TopKEntry `json:"entries"`
}

// UploadTopK 上报一次进程级 Top-K 快照（X-Agent-Token 鉴权的 agent 面）。
func (c *Client) UploadTopK(ctx context.Context, agentID uint64, snap TopKSnapshot) error {
	path := fmt.Sprintf("/api/v1/agents/%d/topk", agentID)
	return c.call(ctx, http.MethodPost, path, snap, nil, nil)
}
