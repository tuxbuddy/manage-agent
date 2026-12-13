package taskrunner

// 错误码 taxonomy。字符串被 task-manager 的 TaskReport 消费者直接
// switch case 使用——必须保持稳定。
const (
	// ErrDownload 是 filepull 阶段（网络/gateway/file-svc）层面的失败，
	// 包含下载流被截断、无权限、中途断连等。
	ErrDownload = "E_DOWNLOAD"
	// ErrMD5Mismatch 是 filepull 完成但下载体的 MD5 不等于 artifact_md5。
	// 发生时 runner 必须 NOT 进入 unpack / exec。
	ErrMD5Mismatch = "E_MD5_MISMATCH"
	// ErrUnpack 覆盖 tar.gz 解析失败、path traversal、磁盘写错等。
	ErrUnpack = "E_UNPACK"
	// ErrExecNonzero 是 run.sh 返回非零退出码（含 "run.sh not found" 的
	// exit_code=127 场景）。report.exit_code 携带实际值。
	ErrExecNonzero = "E_EXEC_NONZERO"
	// ErrTimeout 是 exec 阶段超过 timeout_seconds 被强制终止。
	ErrTimeout = "E_TIMEOUT"
	// ErrReport 是 agent→gateway→task-manager 的回报链路失败，通常由
	// spool.go 负责把这类报告落盘等待下次 agent 启动重送。
	ErrReport = "E_REPORT"
	// ErrCanceled 是 runner 收到 cancel 信号后的终态（非失败，但属于
	// "未成功执行完" 的分支；映射到 task 的 CANCELED）。
	ErrCanceled = "E_CANCELED"
	// ErrPolicyDenied 是任务在执行前被节点本地策略拒绝（manage-agent#29），
	// 对应终态 DENIED 而非 FAILED；ErrorMessage 携带拒绝详情。
	ErrPolicyDenied = "E_POLICY_DENIED"
)

// ValidErrorCodes 返回所有合法错误码。仅用于测试中的穷举校验，确保
// 常量列表与 Runner 实际使用的错误码保持同步。
func ValidErrorCodes() []string {
	return []string{
		ErrDownload, ErrMD5Mismatch, ErrUnpack,
		ErrExecNonzero, ErrTimeout, ErrReport, ErrCanceled,
		ErrPolicyDenied,
	}
}
