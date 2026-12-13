package taskrunner

import (
	"context"
	"encoding/json"
	"time"

	"github.com/oekit/logx"
)

// 终态字符串。task-manager 侧在 store.MarkTargetAck 中把这些字符串
// 持久化进 ops_tasks.task_targets.status，不得随意改动。
const (
	StatusSuccess  = "SUCCESS"
	StatusFailed   = "FAILED"
	StatusCanceled = "CANCELED"
	// StatusDenied 表示任务被节点本地策略拒绝（manage-agent#29）。
	// 与 FAILED / CANCELED 语义区分：FAILED 是「执行了但没成」，
	// DENIED 是「节点拒绝执行」，ErrorMessage 携带
	// "DENIED_BY_LOCAL_POLICY: <原因>: <详情>"。新增枚举不改动既有取值。
	StatusDenied = "DENIED"
)

// outputInlineLimit 是 inline output 的字节上限（64KB）。超过部分由调
// 用方上传到 CAS 后只在 Report 中填 output_ref + output_preview(4KB)。
// 超长 output 走 CAS 上传的机制见 docs/large-data-pull-protocol.md。
const (
	OutputInlineLimit  = 64 * 1024
	OutputPreviewLimit = 4 * 1024
)

// Report 是 run_artifact 的终态上报载荷。它会被 router 层序列化成
// TaskReport 帧（sibling 与 filepull.Report / upgrade.Report 对称），
// 最终由 task-manager 侧写入 task_targets 的 exit_code / output_preview
// / output_ref / started_at / ended_at / error_code / error_message 列。
//
// 字段 JSON tag 使用 snake_case；与 task-manager 消费端一致。
type Report struct {
	Status          string `json:"status"`
	ErrorCode       string `json:"error_code,omitempty"`
	ErrorMessage    string `json:"error_message,omitempty"`
	ExitCode        int32  `json:"exit_code,omitempty"`
	StartedAt       int64  `json:"started_at,omitempty"`
	EndedAt         int64  `json:"ended_at,omitempty"`
	OutputPreview   string `json:"output_preview,omitempty"`
	OutputRef       string `json:"output_ref,omitempty"`
	OutputTruncated bool   `json:"output_truncated,omitempty"`
}

// Reporter 把 Report 交给下游传输层（生产环境下是连接到 gateway 的
// TaskReport 帧）。与 filepull.Reporter / upgrade.Reporter 形态完全一致，
// 但特意不互相继承——避免三方耦合。
type Reporter interface {
	ReportTaskStatus(ctx context.Context, taskID string, agentID uint64, rpt Report) error
}

// LogReporter 把 Report 直接写到 zap 日志，不做网络传输。生产环境只在
// gateway 未就绪时兜底使用；单测中可作为 Report 捕获器。
type LogReporter struct {
	Log logx.Logger
}

// ReportTaskStatus 打印一条 info 级日志。当 r 或 r.Log 为 nil 时直接返回，
// 方便在被注入为接口时容忍 default-zero-value。
func (r *LogReporter) ReportTaskStatus(_ context.Context, taskID string,
	agentID uint64, rpt Report) error {
	if r == nil || r.Log == nil {
		return nil
	}
	r.Log.Info("task_runner report",
		"task_id", taskID,
		"agent_id", agentID,
		"status", rpt.Status,
		"error_code", rpt.ErrorCode,
		"exit_code", rpt.ExitCode,
		"started_at", rpt.StartedAt,
		"ended_at", rpt.EndedAt,
		"output_preview_bytes", len(rpt.OutputPreview),
		"output_ref", rpt.OutputRef,
		"output_truncated", rpt.OutputTruncated)
	return nil
}

// MarshalReport 把 Report 编码成 JSON bytes，供 router/spool 在帧载荷
// 组装时统一使用，避免多个地方各自写字段名。
func MarshalReport(rpt Report) ([]byte, error) { return json.Marshal(rpt) }

// UnmarshalReport 是 MarshalReport 的反操作，主要给测试与 spool 重放使用。
func UnmarshalReport(b []byte) (Report, error) {
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return Report{}, err
	}
	return r, nil
}

// nowUnix 抽出来便于测试注入 clock；生产路径直接调时间包的 Now。
var nowUnix = func() int64 { return time.Now().Unix() }
