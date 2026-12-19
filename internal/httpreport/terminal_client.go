package httpreport

import (
	"context"
	"fmt"
	"net/http"
)

// TerminalWorkInput 控制面下发给某终端会话的一条输入。
type TerminalWorkInput struct {
	ID        uint64 `json:"id"`
	SessionID uint64 `json:"session_id"`
	Data      string `json:"data"`
}

// TerminalWork agent 单轮拉取结果：活跃会话列表 + 未投递输入。
type TerminalWork struct {
	Sessions []uint64            `json:"sessions"`
	Inputs   []TerminalWorkInput `json:"inputs"`
}

// TerminalOutputReport 终端输出片段 / shell 退出回传。
type TerminalOutputReport struct {
	SessionID uint64 `json:"session_id"`
	Data      string `json:"data"`
	Exited    bool   `json:"exited"`
	ExitCode  int    `json:"exit_code"`
	// AckInputIDs 本会话已成功写入 stdin 的输入 id（issue #96 投递确认）：
	// 服务端置 acked_at 后永不再投；未确认的输入在租约过期后重投——
	// 命令至多重执行一次，不静默丢失。
	AckInputIDs []uint64 `json:"ack_input_ids,omitempty"`
}

// TerminalWork 拉取本节点的活跃终端会话与未投递输入（输入领取即标记已投递）。
// waitMs > 0 时带 wait_ms 长轮询参数（#115），并改走超时更长的专用客户端；
// 服务端未开启长轮询时会忽略该参数立即返回（行为退化为短轮询）。
func (c *Client) TerminalWork(ctx context.Context, agentID uint64, limit, waitMs int) (*TerminalWork, error) {
	path := fmt.Sprintf("/api/v1/agents/%d/terminal-work?limit=%d", agentID, limit)
	cl := c.http
	if waitMs > 0 {
		path += fmt.Sprintf("&wait_ms=%d", waitMs)
		cl = c.longPoll
	}
	var out TerminalWork
	if err := c.callWithClient(cl, ctx, http.MethodGet, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ReportTerminalOutput 回传终端输出片段；Exited=true 表示 shell 已退出。
func (c *Client) ReportTerminalOutput(ctx context.Context, agentID uint64, report TerminalOutputReport) error {
	path := fmt.Sprintf("/api/v1/agents/%d/terminal-output", agentID)
	return c.call(ctx, http.MethodPost, path, report, nil, nil)
}
