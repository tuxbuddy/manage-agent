# 插件遥测分级管道与批量上报（issue #8）

## 背景

eBPF Sensor（#1）产出三类价值与体量不同的数据。此前全量走单一
「丢最旧」内存队列（深度 256、单上传 goroutine）：控制面短暂不可用就会
把最关键的 OOM / 异常退出证据挤掉；SDK 每次 Push 新建 Unix socket、
单帧上限 200KiB。

## 分级（agent 侧 internal/httpreport）

插件载荷（zlib PluginData）按 `DataType` 分流到三条独立通道
（`classifyTelemetry`，解析失败按 metrics 历史默认通道处理）：

| 层级 | DataType | 内存队列 | 溢出/上传失败策略 |
| --- | --- | --- | --- |
| metrics | TMMetrics*/TMTsMetric/OTLPMetrics/Prometheus/Traces 及解析失败 | 256，丢最旧 | metrics：丢弃并计数；events/artifacts：落盘 spool |
| events | TMLogs/OTLPLogs、bpf 直方图(41)/内核事件(42) | 512 | 落盘 spool（不丢），落盘失败才丢弃并计数 |
| artifacts | TMByte/TsByte 透传字节流 | 64 | 同 events |

常驻插件事件流（manage-agent#81）：`telemetry.bpf_stream.enabled: true` 时
插件管理器为启用的常驻插件（`mode: daemon` / `timeout<0`）接管 stdout，逐行
有界读取（单行上限 1MiB，超长丢弃并告警），经 `internal/sensorline` 共享
分类器（与诊断任务路径同一套）分流：

- `schema == "bpf-event/v1"` → PluginData(data_type=42)，按 5s / 200 行 /
  1MiB 批量走本管道 events 级（队列 + spool 补发，原始 `observed_at` 保留）；
- `record == "histogram"` → 与同 `artifact_ref` 的事件配对补齐 unit/labels/
  source/resource_id，封装为 manage-service typed.go 约定的直方图批次形态
  （data_type=41）走 events 级；
- `record` 其他值（`probe.status` / `*.stats` 等）→ 只写结构化日志与
  `manage_agent_bpf_stream_local_records_total{plugin}` 指标，不进控制面
  事件表（kind 表零污染）。

开关默认 `false`：关闭时不接管 stdout、不启动读 goroutine、无任何上行流量。

- 上传通道按级隔离：每级独立 goroutine 与独立超时预算（默认 30s/3 次
  尝试），大指标批次不再阻塞关键事件（`TestPluginReporter_EventsNotStarvedByMetrics`）。
- 磁盘 spool：`<data_dir>/telemetry/spool/{events,artifacts}`，一条一个
  文件（原子写，文件名含纳秒时间戳与 taskID），容量缺省 256MB
  （`control_plane.telemetry_spool_max_mb`，可 `telemetry_spool_dir` 覆盖目录）。
  超限按层级淘汰最旧（事件积压不挤掉制品，反之亦然）。
- 补发：每 5s 一轮，events 优先于 artifacts，层内 FIFO（落盘顺序）；
  控制面恢复后一轮内消化全部积压。载荷原样落盘/补发，**原始时间戳不丢**；
  进程重启后从磁盘继续（`TestTelemetrySpool_FIFOAndRestart`）。

## 自监控指标

`PluginReporter.Stats()` 返回 `TelemetryStats`：

- `Dropped[data_type][reason]`：`dropped_total{data_type,reason}` ——
  metrics 的 `queue_overflow` / `upload_failed`，events/artifacts 的
  `spool_write_failed`；
- `Spooled[...][reason]`：溢出（`queue_overflow`）与上传失败
  （`upload_failed`）落盘条数；
- `Replayed` / `ReplayFailed` / `UploadFailures`：补发与上传失败计数；
- `SpoolItems` / `SpoolBytes`：磁盘积压深度与字节数；
- `AvgUploadMillis`：平均单条上传时延。

批次丢弃每 100 条打一条节流告警日志。

## SDK（manage-plugins/sdk）

- **长连接复用**：`Client`（`NewClient()`）惰性拨号、互斥串行写帧、写失败
  自动重连一次（agent 重启 / socket 重建自愈）；`SocketPath` 变更强制重连。
  包级 `Push` / `PushMetricsData` 底层走共享 Client——高频小批量不再每条
  消息新建连接（`TestClient_ConnectionReuse`），入参校验与线上帧格式不变。
- **批量与分片**：`PushMetricsDataBatch(name, version, attr, items)` 把多条
  MetricsData 打包成多个 ≤200KiB 的 PluginData 帧（每帧尽量装满条目），
  经 `Client.PushBatch` 顺序发送；agent 逐帧转发，总批量不受单帧上限约束
  （`TestPushMetricsDataBatch_ShardsAcrossFrames`：40 条 ≈320KB → ≥2 帧，
  条目不丢）。单条目自身超限显式报错（无服务端重组语义，请拆小条目）。
- **向后兼容**：单帧 `Push` 行为、校验规则、错误文案不变；旧插件无需改造。

## 与其他机制的边界

- 命令回执走任务 Outbox（issue #3）；插件遥测走本管道，二者磁盘形态独立
  （outbox 是 SQLite，遥测是逐条文件），未复用底层原语但职责不重叠。
- artifacts 当前保证「不丢 + 补发」，元数据登记与按需分片上传对象存储
  （上报引用而非小消息）需要控制面配套 API，见 §差距。

## 测试

- `go test -race ./internal/httpreport`：分级分类、spool FIFO/重启/容量、
  事件落盘-恢复补发、事件不被指标饿死、丢弃计数可查询。
- `go test -race ./internal/datachan/...`：socket 服务契约不变。
- 插件仓 `manage-plugins/sdk` 下 `go test ./...`：连接复用、断线重连、批量分帧、单条目超限、
  校验拒绝、无服务端报错。

## 差距（如实声明）

1. artifacts 走的是「spool + 小消息补发」的保底形态；「落盘为文件制品 +
   上报元数据引用 + 按需分片上传」需要 manage-service 提供制品登记 API
   （对应 tuxbuddy/manage-service#8 的下游配套），当前未实现。
2. ~~`Stats()` 尚未接入 HTTP 状态端点~~ **已落地**：`Stats()` 与队列深度
   经 `metrics.SetTelemetrySource` 接入本地 Prometheus 抓取面
   `GET /metrics`（缺省 `127.0.0.1:19714`），见 [metrics.md](metrics.md)；
   控制台侧另有 `agent_telemetry_*` 扁平样本随 `enable_metrics` 推送。
3. ~~上传时延只有平均值~~ **已落地**：新增
   `manage_agent_telemetry_upload_duration_seconds{tier}` 直方图
   （`ObserveTelemetryUpload`），`AvgUploadMillis` 保留兼容。
