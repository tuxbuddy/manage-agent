package httpreport

import (
	"context"
	"fmt"
	"net/http"
)

// CommandTask 是控制面下发给 agent 的一条命令。
type CommandTask struct {
	ActionID    uint64 `json:"action_id"`
	BatchID     string `json:"batch_id"`
	Title       string `json:"title"`
	CommandLine string `json:"command_line"`
	TimeoutSec  int    `json:"timeout_sec"`
}

// CommandReport 是 agent 回传的执行结果。
type CommandReport struct {
	Status     string `json:"status"`
	ExitCode   int    `json:"exit_code"`
	Output     string `json:"output"`
	Error      string `json:"error,omitempty"`
	StartedAt  int64  `json:"started_at"`
	FinishedAt int64  `json:"finished_at"`
	// Attempt / FencingToken 是幂等去重三元组的后两元（task_id 在 URL 路径里，
	// 见 issue #3）。控制面按三者去重属于 manage-service 的配套改造；
	// 当前值由本地 Outbox 合成（首次执行 attempt=1），控制面可暂不消费。
	Attempt      int64  `json:"attempt,omitempty"`
	FencingToken string `json:"fencing_token,omitempty"`
}

// ReportStatusDenied 表示命令被节点本地策略拒绝（manage-agent#29）。
// 与 success / failed / timeout 并列；Error 字段携带
// "DENIED_BY_LOCAL_POLICY: <原因>: <详情>" 格式的结构化拒绝原因。
const ReportStatusDenied = "denied"

// CommandTasks 拉取并租用本节点的待执行命令。
func (c *Client) CommandTasks(ctx context.Context, agentID uint64, limit int) ([]CommandTask, error) {
	path := fmt.Sprintf("/api/v1/agents/%d/command-tasks?limit=%d", agentID, limit)
	var payload struct {
		List []CommandTask `json:"list"`
	}
	if err := c.call(ctx, http.MethodGet, path, nil, nil, &payload); err != nil {
		return nil, err
	}
	return payload.List, nil
}

// ReportCommandTask 回传命令执行结果。
func (c *Client) ReportCommandTask(ctx context.Context, agentID, actionID uint64, report CommandReport) error {
	path := fmt.Sprintf("/api/v1/agents/%d/command-tasks/%d/result", agentID, actionID)
	return c.call(ctx, http.MethodPost, path, report, nil, nil)
}
