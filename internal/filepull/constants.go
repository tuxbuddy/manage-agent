// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package filepull

// DefaultChunkSize 是单次 CHUNK_PUT 载荷的字节数。
// 该值与下载侧 ArtifactClient 的分块大小保持一致，使 artifact-proxy
// 协议两端都能与 FileSvc 约定的 64KB 分块对齐
// （参见 proto/file/file.proto 中 BeginUploadRequest.chunk_size）。
const DefaultChunkSize = 64 * 1024

// DefaultMaxFileSize 是 action 未指定 max_size 时，FilePuller 单次拉取
// 任务可读取的字节数上限。该取值与变更 add-agent-file-pull-channel 的
// design.md §D1 一致："全量读入内存，max_size 上限 10MB"。
const DefaultMaxFileSize = 10 * 1024 * 1024
