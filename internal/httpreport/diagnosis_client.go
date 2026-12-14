package httpreport

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// kindDiagnosis 是诊断结果在本地 Outbox 里的类别（与 command/ops 并列）。
// 用字面常量而非 outbox.Kind* 是因为 outbox 包不在本 issue 的改动边界内；
// Kind 只是落盘的字符串列，新增类别无需改包。
const kindDiagnosis = "diagnosis"

// DiagnosisTask 是控制面下发的诊断任务（与 manage-service
// diagnosis.AgentTask 同构，见 manage-service docs/DIAGNOSIS.md「拉取」）。
type DiagnosisTask struct {
	TaskID      uint64          `json:"task_id"`
	AttemptID   int             `json:"attempt_id"`
	Template    string          `json:"template"`
	Params      json.RawMessage `json:"params"`
	DurationSec int             `json:"duration_sec"`
	// RiskLevel / RequiredCapability 由控制面透传，节点按自身能力本地把关。
	RiskLevel          string `json:"risk_level"`
	RequiredCapability string `json:"required_capability"`
}

// DiagnosisUnloadDirective 是卸载指令：取消 / 租约超时的任务必须先于新任务
// 停止采样并卸载探针，随后以 status=probe_unload 回传确认。
type DiagnosisUnloadDirective struct {
	TaskID   uint64 `json:"task_id"`
	Template string `json:"template"`
	// Reason ∈ canceled / lease_expired。
	Reason string `json:"reason"`
}

// DiagnosisPull 是一次拉取的结果：新任务 + 待确认卸载的旧任务。
type DiagnosisPull struct {
	List    []DiagnosisTask            `json:"list"`
	Unloads []DiagnosisUnloadDirective `json:"unload_directives"`
}

// DiagnosisArtifact 是结果里登记的制品引用（控制面 ArtifactRef 的节点侧
// 子集：ttl_hours / download_path 由控制面按自身配置补齐）。
type DiagnosisArtifact struct {
	ArtifactID uint64 `json:"artifact_id"`
	SHA256     string `json:"sha256,omitempty"`
	Bytes      int64  `json:"bytes,omitempty"`
	TTLHours   int    `json:"ttl_hours,omitempty"`
}

// DiagnosisReport 是诊断结果回传体（与 manage-service
// parity.reportAgentDiagnosisTask 的请求体同构）。
//
// Status ∈ succeeded / failed / canceled / probe_unload（控制面只接受这四个）。
// Attempt / FencingToken 与 command/ops 同口径：由本地 Outbox 合成后随载荷
// 带给控制面做幂等去重，控制面当前不消费。
type DiagnosisReport struct {
	Status          string             `json:"status"`
	Message         string             `json:"message,omitempty"`
	ActualRuntimeMs int64              `json:"actual_runtime_ms"`
	UnloadConfirmed bool               `json:"unload_confirmed"`
	Evidence        json.RawMessage    `json:"evidence,omitempty"`
	Artifact        *DiagnosisArtifact `json:"artifact,omitempty"`
	Attempt         int64              `json:"attempt,omitempty"`
	FencingToken    string             `json:"fencing_token,omitempty"`
}

// DiagnosisTasks 领取本节点的诊断任务与卸载指令。
func (c *Client) DiagnosisTasks(ctx context.Context, agentID uint64, limit int) (*DiagnosisPull, error) {
	path := fmt.Sprintf("/api/v1/agents/%d/diagnosis-tasks?limit=%d", agentID, limit)
	var payload DiagnosisPull
	if err := c.call(ctx, http.MethodGet, path, nil, nil, &payload); err != nil {
		return nil, err
	}
	return &payload, nil
}

// ReportDiagnosis 回传诊断结果 / 卸载确认。
func (c *Client) ReportDiagnosis(ctx context.Context, agentID, taskID uint64,
	report DiagnosisReport,
) error {
	path := fmt.Sprintf("/api/v1/agents/%d/diagnosis-tasks/%d/result", agentID, taskID)
	return c.call(ctx, http.MethodPost, path, report, nil, nil)
}
