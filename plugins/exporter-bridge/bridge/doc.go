// Package bridge 实现通用 Prometheus exporter 桥接底座（manage-agent#97）。
//
// 把「本机 HTTP /metrics（Prometheus 文本）」或「probe 端点」转成
// manage-agent 遥测：一个通用插件（exporter_bridge）+ 配置条目
// （exporters[] / conf/*.yml 实例文件）接入任意开源 exporter——
// node_exporter（#96）、blackbox_exporter（#98）、nvidia_gpu_exporter（#99）、
// ipmi_exporter（#100）、process-exporter（#101）等，新增 exporter = 加配置。
//
// 组成：
//   - 配置（config.go）：全局参数 + 逐 exporter 实例（exec 二选一 endpoint）、
//     指标过滤策略（metric_allow/deny、label_deny、max_series）、能力探测
//     （requires）、probe 调度表（probes）。
//   - 回环安全（loopback.go）：endpoint URL 必须回环；exec 子进程监听地址
//     从 args 强制校验仅 127.0.0.1（黑名单式 + 缺省 fail-closed）。
//   - 抓取（scrape.go）：有界 body 读取（超限报错）+ 超时。
//   - 解析（parse.go）：prometheus/common/expfmt 文本解析；histogram/summary
//     不展开 bucket/quantile（防基数爆炸），逐条计数。
//   - 策略（policy.go）：名字 allow/deny 正则链、label_deny、max_series
//     硬上限（超限截断 + 计数，不静默）。
//   - 冲突检测（registry.go）：跨 exporter 同名+同标签集 → 启动期拒绝。
//   - 子进程管理（supervisor.go）：启动/健康检查/崩溃指数退避重启/SIGTERM
//     优雅退出/context 取消传导回收；二进制缺失等永久失败 → 结构化
//     unsupported，不空转。
//   - probe 调度（runtime.go）：按 probes[]（target/module/interval）周期
//     调 /probe?target=&module=，解析返回文本转指标（标签 target/module）。
//
// 命名（#97 D3 / #96 D1）：保留上游指标原名；仅重名冲突时拒绝该 exporter
// （不做自动前缀）。
//
// 开关纪律：插件 enable:false + 逐 exporter enabled:false 双层默认关；
// 未启用零子进程、零抓取、零序列（用例红绿可判）。
package bridge
