// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package filepull

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"go.uber.org/zap"
)

// FilePullAction 是 proto/task/action.proto 中 FilePullAction 的内存映射。
// 字段标签与生产端（task-manager 的 structuredEnvelope）保持一致，
// 这样将来从 JSON 切换到 proto 只需改一行。
type FilePullAction struct {
	LocalPath string `json:"local_path"`
	MaxSize   int64  `json:"max_size,omitempty"`
	// Source 会作为 BeginUploadRequest.source 标签回传给 FileSvc。
	// 为空时由 puller 默认填为 "file_pull"。
	Source string `json:"source,omitempty"`
}

// 这些 Status 字符串会出现在 JSON 结果载荷里，是服务间契约的一部分，
// 必须保持稳定（task-manager 会把 JSON 原文持久化到 task_targets.result）。
const (
	StatusOK    = "ok"
	StatusError = "error"

	ReasonFileNotFound = "file_not_found"
	ReasonReadFailed   = "read_failed"
	ReasonUploadFailed = "upload_failed"
	ReasonInternal     = "internal_error"
)

// Report 是通过 Reporter 上报的 JSON 信封，结构由 spec.md 中
// "Happy path file pull" 章节固定下来。
type Report struct {
	Status     string `json:"status"`
	ArtifactID string `json:"artifact_id,omitempty"`
	MD5        string `json:"md5,omitempty"`
	Size       int64  `json:"size,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// Reporter 与 upgrade.Reporter 形态一致，但用于文件拉取报告。
// 单独复制一份结构相同的接口，是为了让两个包彼此解耦。
type Reporter interface {
	ReportTaskStatus(ctx context.Context, taskID string, agentID uint64, rpt Report) error
}

// LogReporter 是只把报告写到日志的默认 Reporter 实现。
type LogReporter struct {
	Log *zap.Logger
}

// ReportTaskStatus 把报告写到所配置的日志记录器。
func (r *LogReporter) ReportTaskStatus(_ context.Context, taskID string, agentID uint64, rpt Report) error {
	if r == nil || r.Log == nil {
		return nil
	}
	r.Log.Info("file_pull report",
		zap.String("task_id", taskID),
		zap.Uint64("agent_id", agentID),
		zap.String("status", rpt.Status),
		zap.String("artifact_id", rpt.ArtifactID),
		zap.String("md5", rpt.MD5),
		zap.Int64("size", rpt.Size),
		zap.Bool("truncated", rpt.Truncated),
		zap.String("reason", rpt.Reason),
		zap.String("detail", rpt.Detail))
	return nil
}

// Config 汇总 FilePuller 在运行时所需的可调参数。
type Config struct {
	AgentID uint64
	// DefaultSource 用作 FileSvc 的 source 标签，仅在 action 未指定
	// source 时生效；NewFilePuller 会将其默认设为 "file_pull"。
	DefaultSource string
	// HardMaxSize 是与 action.max_size 无关、强制生效的字节数上限；
	// NewFilePuller 会将其默认设为 DefaultMaxFileSize。
	HardMaxSize int64
}

// FilePuller 执行三步文件拉取流程（ReadFile → Upload → Report）。
// 按 spec.md 的要求，允许并发调用 Execute。
type FilePuller struct {
	uploader ArtifactUploader
	reporter Reporter
	log      *zap.Logger
	cfg      Config
}

// NewFilePuller 构造一个 FilePuller。uploader 与 reporter 必须非 nil。
func NewFilePuller(uploader ArtifactUploader, reporter Reporter, cfg Config, log *zap.Logger) *FilePuller {
	if log == nil {
		log = zap.NewNop()
	}
	if cfg.DefaultSource == "" {
		cfg.DefaultSource = "file_pull"
	}
	if cfg.HardMaxSize <= 0 {
		cfg.HardMaxSize = DefaultMaxFileSize
	}
	return &FilePuller{
		uploader: uploader,
		reporter: reporter,
		log:      log,
		cfg:      cfg,
	}
}

// Execute 读取 action.LocalPath 处的文件（受 action.MaxSize 与
// cfg.HardMaxSize 共同约束的字节上限），通过 ArtifactUploader 以
// 64KB 分块上传，并通过 Reporter 回传 artifact_id。
//
// 返回的 error 仅供参考；Execute 返回时，Reporter 已经针对每个终态
// 调用过一次了。
func (p *FilePuller) Execute(ctx context.Context, taskID string, action FilePullAction) error {
	if action.LocalPath == "" {
		return p.reportErr(ctx, taskID, ReasonInternal, "local_path is empty")
	}

	// ---------------- 1. ReadFile ----------------
	data, truncated, readErr := p.readFile(action)
	if readErr != nil {
		if errors.Is(readErr, fs.ErrNotExist) {
			return p.reportErr(ctx, taskID, ReasonFileNotFound,
				"file not found: "+action.LocalPath)
		}
		return p.reportErr(ctx, taskID, ReasonReadFailed, readErr.Error())
	}

	// 一次性算出 MD5；它既要传给 BeginUpload 作为 declared_md5，
	// 也会写入最终的 Report。
	digest := md5Hex(data)
	size := int64(len(data))

	// ---------------- 2. Upload ----------------
	src := action.Source
	if src == "" {
		src = p.cfg.DefaultSource
	}
	begin, err := p.uploader.BeginUpload(ctx, size, digest, 0, src)
	if err != nil {
		return p.reportErr(ctx, taskID, ReasonUploadFailed, "begin: "+err.Error())
	}
	for idx, off := int32(0), int64(0); off < size; idx, off = idx+1, off+int64(DefaultChunkSize) {
		end := off + int64(DefaultChunkSize)
		if end > size {
			end = size
		}
		if err := p.uploader.PutChunk(ctx, begin.UploadToken, idx, data[off:end]); err != nil {
			return p.reportErr(ctx, taskID, ReasonUploadFailed,
				fmt.Sprintf("chunk %d: %s", idx, err.Error()))
		}
	}
	// 即便是零字节文件也仍需 FinishUpload，以便用一个有效的 MD5
	//（空字符串的 md5）正常关闭会话。
	finish, err := p.uploader.FinishUpload(ctx, begin.UploadToken)
	if err != nil {
		return p.reportErr(ctx, taskID, ReasonUploadFailed, "finish: "+err.Error())
	}

	// ---------------- 3. Report ----------------
	return p.report(ctx, taskID, Report{
		Status:     StatusOK,
		ArtifactID: finish.ArtifactID,
		MD5:        digest,
		Size:       size,
		Truncated:  truncated,
	})
}

// readFile 按生效的 max_size 字节数读取 action.LocalPath。
// 当文件大小严格超过 max_size 时，仅返回前 max_size 个字节并把
// truncated 置为 true。生效的 max_size 取 min(action.MaxSize,
// cfg.HardMaxSize)，其中 0 表示"仅以 HardMaxSize 为准"。
func (p *FilePuller) readFile(action FilePullAction) ([]byte, bool, error) {
	limit := p.cfg.HardMaxSize
	if action.MaxSize > 0 && action.MaxSize < limit {
		limit = action.MaxSize
	}

	f, err := os.Open(action.LocalPath)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	size := stat.Size()
	truncated := false
	toRead := size
	if toRead > limit {
		toRead = limit
		truncated = true
	}

	buf := make([]byte, toRead)
	if _, err := readFull(f, buf); err != nil {
		return nil, false, err
	}
	return buf, truncated, nil
}

// readFull 是 io.ReadFull 的内联简化版，避免为单次调用引入额外的包依赖。
func readFull(r interface{ Read([]byte) (int, error) }, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			if total == len(buf) {
				return total, nil
			}
			return total, err
		}
	}
	return total, nil
}

func (p *FilePuller) reportErr(ctx context.Context, taskID, reason, detail string) error {
	_ = p.report(ctx, taskID, Report{
		Status: StatusError,
		Reason: reason,
		Detail: detail,
	})
	return fmt.Errorf("file_pull %s: %s", reason, detail)
}

func (p *FilePuller) report(ctx context.Context, taskID string, rpt Report) error {
	if p.reporter == nil {
		return nil
	}
	return p.reporter.ReportTaskStatus(ctx, taskID, p.cfg.AgentID, rpt)
}

// md5Hex 返回 data 的小写十六进制 MD5。
func md5Hex(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

// MarshalReport / UnmarshalReport 暴露给 router 与测试使用，
// 让调用方无需自行重复实现字段布局。
func MarshalReport(rpt Report) ([]byte, error) { return json.Marshal(rpt) }

func UnmarshalReport(b []byte) (Report, error) {
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return Report{}, err
	}
	return r, nil
}
