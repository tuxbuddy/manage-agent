// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

// Package taskrunner 执行 run_artifact 动作：下载 tar.gz 制品，
// 解压到 work 目录后执行 run.sh，
// 并把 stdout/stderr/exit_code 上报回 TaskManager。
//
// 本包与 upgrade / filepull 并列，共同挂接到 action.Router 的
// TASK_PUSH 帧分发表上。run_artifact 的四步线性流程：
//
//	filepull  → 从 gateway 下载由 artifact_md5 标识的 tar.gz
//	unpack    → 解压到 /var/lib/ocm-agent/tasks/<task_id>/work/，拒绝
//	            path traversal
//	exec      → 以 work 目录为 cwd 执行 `sh run.sh $ARGS`，合并 stdout+stderr
//	            超过 timeout_seconds 先 SIGTERM 再 5s 后 SIGKILL
//	report    → 构造 TaskReport 回传 gateway → task-manager
//
// 任意一步失败都会产出带固定 error_code 的最终 Report（见 errors.go）。
// 包内不包含任何 protocol 帧序列化代码——那部分仍由 action.Router 负责。
package taskrunner

// RunArtifactAction 是 action.Envelope.Payload 的 in-memory 形态。
// JSON 标签与 task-manager/internal/service/task_svc_structured.go 中的
// `RunArtifactAction` 严格对齐，确保 gateway 侧无需转码。
type RunArtifactAction struct {
	// ArtifactMD5 是 CAS 主键；runner 据此向 gateway 请求分块下载。
	ArtifactMD5 string `json:"artifact_md5"`
	// ArgsB64 是传给 run.sh 的命令行参数，以 base64 编码透传；
	// 空格分隔，不支持嵌入空格（需嵌入时调用方自行 escape）。
	ArgsB64 string `json:"args_b64,omitempty"`
	// TimeoutS 是 run.sh 进程的执行挂钟墙上时间上限；0/负数时退回到默认 300s。
	TimeoutS int32 `json:"timeout_s,omitempty"`
}
