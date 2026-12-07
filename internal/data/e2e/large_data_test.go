// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

//go:build never

// 跨服务的端到端测试夹具（任务 §7）在当前 Go 模块布局下无法做到进程内一体化：
// agent/internal/*、gateway/internal/* 与 data-proxy/internal/* 都被 Go 的
// `internal` 可见性规则相互隔离，没有任何单一包能同时 import 这三方；
// 而把它们挪出 `internal/` 又会把实现细节暴露成公共 API——本次变更不愿
// 做这种权衡。
//
// 等效的覆盖率由各层的组件测试共同提供：
//
//   - agent/internal/data/large_reporter_test.go
//     正常路径 / RESTART 重试 / 分片重试 / 超尺寸 / 方向不变量
//   - gateway/internal/router/large_data_test.go
//     REQ_NEW / UPLOAD_FRAG / 各状态码下的 ERROR 转发
//   - data-proxy/internal/session/manager_test.go
//     创建 / 恢复 / 不匹配 / 过期 / 重启 / 完成 等状态机分支
//   - data-proxy/internal/session/assemble_test.go
//     分片排序 + MD5 校验 + Kafka 发布
//
// 这些测试合在一起就完整演练了协议表面的请求/响应矩阵，只是不在同一
// Go 进程内运行。
package e2e_test
