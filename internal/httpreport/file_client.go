package httpreport

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// FileWorkRequest 控制面下发给某节点的文件请求（只读：list/stat/read/download）。
type FileWorkRequest struct {
	ID   uint64          `json:"id"`
	Op   string          `json:"op"`
	Path string          `json:"path"`
	Args json.RawMessage `json:"args,omitempty"`
	// LeaseUntil 仅用于控制面观测，agent 侧不依赖该字段。
	LeaseUntil string `json:"lease_until,omitempty"`
}

// FileWork agent 单轮拉取结果。
type FileWork struct {
	Requests []FileWorkRequest `json:"requests"`
}

// FileChunkReport 下载分块：Seq 从 0 连续递增；Last=true 的块携带 TotalSize 与 SHA256。
type FileChunkReport struct {
	Seq  int    `json:"seq"`
	Data []byte `json:"data"`
	Last bool   `json:"last"`
}

// FileResultReport 文件请求回执：done 时可带 Result（小结果）或 Chunk（下载分块）；
// failed / denied 时带 ErrorCode 与 Error。
type FileResultReport struct {
	RequestID uint64           `json:"request_id"`
	Status    string           `json:"status"` // done | failed | denied
	ErrorCode string           `json:"error_code,omitempty"`
	Error     string           `json:"error,omitempty"`
	Result    any              `json:"result,omitempty"`
	Chunk     *FileChunkReport `json:"chunk,omitempty"`
	TotalSize int64            `json:"total_size,omitempty"`
	SHA256    string           `json:"sha256,omitempty"`
}

// FileWork 拉取本节点待处理的文件请求（服务端领取即置 running + 租约）。
func (c *Client) FileWork(ctx context.Context, agentID uint64, limit int) (*FileWork, error) {
	path := fmt.Sprintf("/api/v1/agents/%d/file-work?limit=%d", agentID, limit)
	var out FileWork
	if err := c.call(ctx, http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ReportFileResult 回传文件请求结果 / 下载分块 / 失败原因。
func (c *Client) ReportFileResult(ctx context.Context, agentID uint64, report FileResultReport) error {
	path := fmt.Sprintf("/api/v1/agents/%d/file-result", agentID)
	return c.call(ctx, http.MethodPost, path, report, nil, nil)
}
