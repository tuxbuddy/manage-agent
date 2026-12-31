# manage-agent 指标面（/metrics）

agent 的可观测指标分两层，互为补充：

| 层 | 形态 | 面向 | 开关 |
| --- | --- | --- | --- |
| **本地抓取面** | `GET /metrics`（Prometheus text，缺省 `127.0.0.1:19714`） | 运维侧 Prometheus/Grafana | `metrics.enabled`（缺省 true） |
| **控制台推送面** | `POST /api/v1/agents/{id}/metrics`（既有 ingest 链路） | 产品控制台「整机监控」页 | `control_plane.enable_metrics`（缺省 false） |

两层共用同一份取数实现：主机样本来自 `internal/httpreport` 的 `/proc` 采集，
agent 自身健康（`agent_*`）来自 `internal/metrics.SelfSamples()`。控制台链路
已有存储（`metric_samples`，保留 720h）与页面（`/manage/monitoring`），
推送面新增的 `agent_*` 样本会直接出现在该页的指标名列表中，**无需服务端改造**。

设计参考华佗（huatuo）的三原则：**拉取式采集、事件驱动、有界基数**；
命名与标签风格对齐本套件 manage-service 的 `oekit/metrics` 门面。

### 控制台显示名预置（可选，已端到端验证）

推送面的 `agent_*` 样本默认没有中文显示名；控制台「整机监控」页可用既有
`PUT /api/v1/metrics/meta/{metric}`（管理端登录态）逐个预置中文名与单位，
KPI 卡片与指标表随即按此展示。建议清单（2026-12-14 对全链路栈实测通过：
ingest → `metrics/names` → `metrics/series` → meta 回读）：

| metric | 中文名 | 单位 |
| --- | --- | --- |
| `agent_goroutines` | Agent Goroutine 数 | 个 |
| `agent_uptime_seconds` | Agent 运行时长 | 秒 |
| `agent_command_queue_depth` | 命令队列深度 | 条 |
| `agent_outbox_pending` | 结果 Outbox 积压 | 条 |
| `agent_telemetry_dropped_total` | 遥测丢弃总数 | 条 |
| `agent_telemetry_spool_items` | 遥测落盘积压 | 条 |
| `agent_telemetry_spool_bytes` | 遥测落盘字节 | 字节 |
| `cpu_count` / `disk_total_kb` / `disk_used_kb` / `disk_usage` | CPU 核数 / 磁盘总量 / 磁盘已用 / 磁盘使用率 | 核 / KB / KB / % |

```bash
curl -X PUT "$CONSOLE/api/v1/metrics/meta/agent_goroutines" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"group_name":"agent_self","group_ch_name":"Agent 自身",
       "metrics_ch_name":"Agent Goroutine 数","unit":"个","description":"agent 进程 goroutine 数"}'
```

> 前提：agent 需归属某个项目（`PATCH /api/v1/agents/{id}/assignment`），
> 否则 `metrics/names`、`metrics/series` 按项目查询会返回 project not found。

## 快速开始

```bash
# 本机查看
curl -s localhost:19714/metrics | grep manage_agent_

# Prometheus 抓取（scrape_configs）
- job_name: manage-agent
  scrape_interval: 30s          # agent 侧指标变化不快，30s 足够，开销减半
  static_configs:
    - targets: ['node1:19714', 'node2:19714']   # 需把 listen 放开到网卡地址
```

> 端点缺省只绑 `127.0.0.1`：宿主机上 Prometheus走本机抓取无需改动；
> 跨机抓取时把 `metrics.listen` 改成网卡地址（如 `0.0.0.0:19714`）并用
> 防火墙/安全组限制来源。端点只读、只含指标，无敏感数据，但仍是攻击面，
> 不建议无防护地暴露到公网。

Grafana 面板：导入 [dashboards/manage-agent.json](dashboards/manage-agent.json)
（Overview / 控制面 / 遥测管道 / 命令与运维 / 主机资源 / 插件 六个分区）。

## 指标清单

命名前缀一律 `manage_agent_`；`*_total` 为累计量（counter），其余为瞬时量（gauge）。
直方图统一 `_seconds` 后缀。

### 进程与构建

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `version_info` | gauge | `version` | agent 版本，值恒为 1 |
| `agent_uptime_seconds` | gauge | – | 进程运行时长 |
| `agent_goroutines` | gauge | – | goroutine 数 |
| `agent_mem_used_bytes` | gauge | – | 进程 RSS（读 `/proc/self/statm`，无 STW） |
| `agent_cpu_percent` | gauge | – | 进程 CPU%（`/proc/self/stat` 差分，相对单核） |
| `go_*` / `process_*` / `app_build_info` / `start_time_seconds` | – | – | oekit 门面内置（Go 运行时、进程、构建信息） |

### 控制面通道

`Client.call` 单点观测，全部出站控制面请求（含心跳/注册/命令/ops/清单/插件数据/物料）。

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `control_plane_requests_total` | counter | `op`, `result` | 请求累计次数 |
| `control_plane_request_duration_seconds` | histogram | `op` | 请求耗时（桶上界 5ms…30s） |

`op` 为有界枚举：`register / heartbeat / repository_configs / repository_ack /
plugin_data / command_poll / command_result / ops_poll / ops_result / inventory /
diagnosis_poll / diagnosis_result / k8s_resources / file_poll / file_result /
metrics_push / topk_push / artifact_download / artifact_upload / other`（新增端点必须先在
`metrics.CPOp` 登记，未登记一律折叠 `other`）；`result ∈ {success, error}`。

### 遥测管道（插件数据分级上报）

拉取式：仅 scrape 时读 `PluginReporter.Stats()` 快照，平时零成本。

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `telemetry_dropped_total` | counter | `tier`, `reason` | 丢弃条数（metrics=丢最旧；events/artifacts=落盘失败才丢） |
| `telemetry_spooled_total` | counter | `tier`, `reason` | 溢出/上传失败落盘条数 |
| `telemetry_replayed_total` | counter | `tier`, `result` | spool 补发结果 |
| `telemetry_upload_failures_total` | counter | `tier` | 上传失败尝试次数 |
| `telemetry_upload_duration_seconds` | histogram | `tier` | 单条上传耗时（含预算内重试） |
| `telemetry_queue_depth` | gauge | `tier` | 内存队列深度（metrics/events/artifacts = 256/512/64） |
| `telemetry_spool_items` / `telemetry_spool_bytes` | gauge | – | 磁盘积压深度与字节数 |
| `bpf_stream_local_records_total` | counter | `plugin` | 常驻插件 stdout 本地记录（`probe.status`/`*.stats` 等，不进控制面事件表；manage-agent#81） |

`tier ∈ {metrics, events, artifacts}`；`reason ∈ {queue_overflow, upload_failed,
spool_write_failed}`。bpf 直方图(41)/内核事件(42) 归 events 级。

**如何判断插件补传已完成**

`POST /api/v1/agents/{id}/plugin-data` 只有在 HTTP 成功、业务码为 0、`data.ok` 为真且 `data.rows` 是非负整数时才算收到确认。提交成功后若响应丢失，重试命中服务端去重时，`rows=0` 也是有效确认。空的 200、网关页面和不完整的回执会触发失败处理。替换网关时需原样转发后端响应体。

排查时对照 `telemetry_replayed_total` 和 `telemetry_spool_items`。启用落盘的事件和附件在补传未确认时保留文件，下次继续尝试。目录不可写、队列超限或超过保留期仍可能丢失，需同时查看降级与淘汰计数。内存批次和其他上报接口各自有独立的确认机制。

**普通插件指标的重试范围**

普通插件上报进入内存指标队列时绑定原节点。Agent 在一次上传的多次尝试之间复用同一个 `X-Manage-Plugin-Upload` 编号和同一份压缩内容。独立批次各用新编号，内容相同也可以分别写入。节点重新注册且编号改变后，排队或等待重试的旧指标不会发送到新节点。命中 HTTP 409 和业务码 1005 时停止该批次的重试，核对节点归属和内容。丢弃继续计入 `telemetry_dropped_total`。

控制面需先完成回执表迁移并升级全部副本。对普通插件数据（类型 0 或 1），服务在每个节点保留最近 64 个有效回执，最长 600 秒。重试不会续期。网关须保留单个请求头和原始请求体。旧服务、没有编号、回执过期或超出容量时仍有重复风险。内存队列不会在 Agent 重启后恢复，事件和附件仍沿用各自的磁盘补传策略。ClickHouse 与控制库分开提交，结果未知时须对账。

### 本地持久化容量（issue #42）

四套机制（任务结果、未确认小报文、插件遥测、主机指标）
的统一容量口径。拉取式：仅 scrape 时读 `heartbeat.SnapshotStats()` 快照；
同一份数据随心跳 `persistence_stats` 块上报控制面（两处口径一致）。

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `persistence_limit_entries` / `persistence_limit_bytes` | gauge | `mechanism` | 配置上限（0 = 该维度不限） |
| `persistence_used_entries` / `persistence_used_bytes` | gauge | `mechanism` | 当前占用 |
| `persistence_dropped_total` | counter | `mechanism`, `payload_type` | 累计丢弃（写入被拒/显式放弃） |
| `persistence_evicted_total` | counter | `mechanism`, `payload_type` | 累计驱逐（容量淘汰/保留期清除） |
| `persistence_degraded` | gauge | `mechanism` | 降级态（1 = 如 spool 目录不可创建退化为内存） |
| `persistence_watermark` | gauge | `mechanism` | 水位态（1 = 用量达阈值，缺省 80% 上限） |

`mechanism ∈ {report_spool, pending_queue, telemetry_spool, host_metrics}`；
`payload_type ∈ {report, small_data, events, artifacts, samples}`（有界枚举）。
水位告警是**事前**信号：达到 `persistence.watermark_percent` 即置位并打
warn 日志，而不是等真丢数据才报。

### 边缘离线自治（issue #43）

拉取式：仅 scrape 时读 `edge.SnapshotSource()` 快照；**未接线时系列整体
缺席**（用缺席表达功能未启用）。同一份数据随心跳 `edge` 块上报控制面。

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `edge_offline` | gauge | – | 是否离线（1=离线，传输失败连击判定） |
| `edge_offline_since_timestamp_seconds` | gauge | – | 当前离线窗口起点 Unix 时间戳；在线为 0 |
| `edge_offline_windows_total` | counter | – | 累计离线窗口数 |
| `edge_local_plan_runs_total` | counter | `plan`, `result` | 离线窗口内本地计划执行数 |
| `edge_replayed_total` | counter | – | 恢复后补发条数（与 `telemetry_replayed_total` 同源） |

`result ∈ {ok, denied, error}`；`plan` 是配置声明的计划名（有界）。
离线判定语义：**收到 HTTP 响应即为可达**（401/业务错误不算离线），
只有传输层失败（连接拒绝/超时）才累计连击——避免把「被拒」误判成「失联」。

### 结果 Outbox

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `outbox_entries` | gauge | `state` | 条目数（`pending/acked/exhausted`；scrape 时跑一次 SQLite 计数） |
| `outbox_replay_total` | counter | `result` | 补发循环投递结果 |

### 命令与运维

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `commands_total` | counter | `result` | 命令结果（执行/超时/策略拒绝都汇入 deliver 单点） |
| `command_duration_seconds` | histogram | – | 执行耗时（被拒绝的任务不计入） |
| `commands_running` | gauge | – | 正在执行的命令数 |
| `command_queue_depth` | gauge | – | 待执行队列深度（`execute_commands` 关闭时系列缺席） |
| `ops_tasks_total` | counter | `result` | 运维任务结果 |
| `ops_task_duration_seconds` | histogram | – | 运维耗时（桶上界 1800s） |

`result` 经 `StatusResult` 归一：`success / failed / timeout / denied / unknown /
other`（未知状态折叠 `other`，基数不外溢）。

### 上报循环自监控

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `metrics_push_total` | counter | `result` | 主机和自身指标每次 HTTP 上报的结果。一次补传可分多批 |
| `metrics_push_pending` | gauge | – | 待确认的样本数，包括已落盘且正在发送的批次 |
| `metrics_push_dropped_samples_total` | counter | `reason` | 按丢弃原因分组。`capacity` 容量不足，`agent_changed` 归属改变，`expired` 超期，`corrupt` 批次损坏 |
| `inventory_uploads_total` | counter | `result` | 清单上报尝试 |
| `inventory_collection_duration_seconds` | histogram | – | 单轮采集+上报耗时（含 rpm -qa） |
| `inventory_last_success_timestamp_seconds` | gauge | – | 最近成功时间（告警用） |
| `process_top_k_push_total` | counter | `result` | 进程级 Top-K 快照上报控制面的结果（按快照粒度，缺省关闭时恒 0） |

#### 主机指标断线与重启

启用 `control_plane.enable_metrics` 后，Agent 默认先把主机样本写入 `<data_dir>/host-metrics/queue.sqlite`，再发送 HTTP 请求。目录仅供该 Agent 使用，权限为 0700，主文件为 0600。请挂载可跨重启保留的私有卷，给 SQLite 索引、日志和临时文件另留空间。存放的内容包括指标名、时间、标签和值，以及控制面地址、机器标识和注册 ID 的组合摘要。库中不保存令牌。按主机监测数据保护目录和备份，不要复制给其他节点。

| `persistence.host_metrics` 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `disabled` | `false` | 设为 `true` 使用进程内队列，已有磁盘队列暂停读取 |
| `max_entries` | 50,000 | 样本数，最多 500,000 |
| `max_bytes` | 16 MiB | 已编码的样本字节，最多 256 MiB，不含 SQLite 占用 |
| `retain_sec` | 86,400 | 按入队时刻计，最长一天。设为 0 也使用默认值 |
| `replay_rate_per_sec` | 4 | 磁盘队列的发送速率，单位为批次每秒，最多 20 |

每批最多 1,000 条。普通采集周期也会写盘。回执不确定时保留整批和原始时间，重启后先重发队首。服务返回成功且 `accepted` 等于发送条数才确认，带新增和去重统计的回执还需两项非负且总数相符。只有同时收到 HTTP 503、业务码 `1007`、`X-Manage-Ingest: refused` 和 1 到 60 秒的整数 `Retry-After`，才在本进程内按指定时间退避。退避中仍可收集新样本。

- 容量用尽时保护可能已提交的队首，优先淘汰其后最早的未发批次。新批次连同队首仍装不下时只拒绝新批次。缩小上限后若单个队首已超限，会保留到确认或过期。过期清理发生在采集和补发时。控制面、机器标识或注册 ID 改变后，不向新身份发送旧数据。
- 目录不可用或打开失败时，进程会降级到 10,000 条的内存队列，修复权限或磁盘后重启。运行中事务失败时保留原队列，并用内存临时接收本轮样本，后续周期重试写盘。内存内容在进程退出时丢失。检查 `degraded`、`watermark`、丢弃和淘汰数，先确认控制面已收到积压，再停用或降级。
- 心跳 `persistence_stats` 中的 `host_metrics` 提供存储方式、待确认数、最早入队和本进程最近确认时间。时间为 Unix 秒。补传、丢弃、淘汰计数随进程重置。降级期间条数可包含内存样本，字节仅计磁盘中的已编码数据。旧客户端缺少该项时无法判断积压量。
- 支持回执的服务对带节点标识、时间戳和标准主机指标的完整批次保留最近 16 个摘要，最长 24 小时。旧服务、超过窗口、不完整的自定义指标、外部存储写入与回执之间的中断仍可能产生重复。可按服务端实收时间范围与计数核对。插件、进程排行及离线计划独立处理。

### 自助升级

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `selfupdate_rounds_total` | counter | `result` | 轮询轮次（`ok/error`） |
| `selfupdate_updates_total` | counter | – | 二进制替换成功次数（待 supervisor 重启） |

### 插件（拉取式，条目数 = 已配置插件数）

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `plugin_enabled` | gauge | `plugin` | 是否启用 |
| `plugin_state` | gauge | `plugin`, `state` | 状态 one-hot：`idle/running/backoff/crashloop/failed/disabled/other` |
| `plugin_restarts_total` | counter | `plugin` | 守护重启累计 |
| `plugin_last_run_timestamp_seconds` | gauge | `plugin` | 最近执行时间；0=从未执行 |

### 主机资源（`metrics.host: true`，scrape 时读 /proc）

与控制台上报同源不同实例；单位已规范化（KB → bytes），累计量用 counter：

`host_cpu_usage_percent`、`host_load1/5/15`、`host_mem_total_bytes`、
`host_mem_used_bytes`、`host_mem_usage_percent`、`host_disk_total_bytes`、
`host_disk_used_bytes`、`host_disk_usage_percent`、`host_net_rx_bytes_total`、
`host_net_tx_bytes_total`、`host_cpu_count`。

### 进程级 Top-K（`control_plane.enable_process_top_k`，缺省 false）

「谁在占资源」的资源视角：每个周期按 **CPU 占用百分比**与**常驻内存**各取
Top-N 个进程，按控制面 Top-K 上报契约 `POST /api/v1/agents/:agent_id/topk`
送控制面（落指标面 `metric_samples`：启用 ClickHouse 时走镜像面，否则关系库；
保留 720h）。

| 指标（快照 `metric` 字段） | 条目字段 | 说明 |
| --- | --- | --- |
| `topk.process.cpu_pct` | `pid`、`comm`、`value` | 单核口径的 CPU 占用百分比（100% = 一个核跑满，与 top 一致） |
| `topk.process.rss_kb` | `pid`、`comm`、`value` | 常驻内存（KiB） |
| `topk.process.fd_size`（#80，开关开时） | `pid`、`comm`、`value` | fd 上限扩容值（status `FDSize`，**非实际打开数**）——泄漏趋势与斜率看这里 |
| `topk.process.nthreads`（#80，开关开时） | `pid`、`comm`、`value` | 线程数（status `Threads`）——线程池失控/线程泄漏趋势 |

**进程域 FD/线程榜**（#80，`control_plane.process_top_k_extra_fields`，**缺省
false**）：在 CPU/RSS 榜之外增发两个独立榜，用于长周期进程劣化（fd 泄漏、
线程池失控）的趋势观测。fd 大户与 RSS/CPU 榜可完全不相交（排序需要全量值），
开启后每进程每 tick 多读一次 `/proc/<pid>/status`（进程数有界，最坏
`process_top_k_max_processes` 次/tick；status 读失败的进程跳过不进榜）。
口径如实：`fd_size` 是 fd 上限扩容值而非精确打开数（精确计数需 readdir
`/proc/<pid>/fd`，开销随 fd 数线性，立项 D1-A 判定零开销口径先行）。适合
数据库/网关类节点开启，边缘节点无意义。

- **契约对齐**：指标名必带控制面保留前缀 `topk.`（`toptelemetry.MetricPrefix`，
  缺前缀摄取面 400 拒收）；条目字段与控制面 `Entry` 逐字段一致。`container`
  是控制面维度白名单之一，但 `/proc` 采集面拿不到容器归属 ⇒ 省略。
- **排名由控制面重算**：节点侧只截断与组条目，不固化排名 ⇒ 两侧口径不分裂
  （控制面摄取侧按 value 降序截断到 K=10；查询侧按 `(pid, comm, container)`
  聚合窗口内样本，按窗口合计 Sum 降序排名、同值按 pid/comm 稳定排序，
  见 manage-service 的 TopK 查询）。
- **`proc_key` 只在节点侧**：`pid:启动时刻` 用作 CPU 差分键——pid 复用后是
  另一个进程，不能沿用旧进程的 jiffies 基准（否则会算出荒谬的占用）；它
  **不进上报契约**，控制面序列键是 `(agent, metric, pid, comm, container)`。
- **首轮没有 CPU 值**：CPU 占用需要两次采样差分，第一轮只出内存榜。
- **为什么走 /proc 而不是 eBPF**：进程级 Top-K 不依赖内核探针与特权，覆盖任意
  Linux 发行版，与 ebpf-sensor 的内核事件面互补而非重叠。
- **为什么不上本地抓取面**：进程维度进 label 会让抓取面基数爆炸（每进程一条
  时间序列），且抓取面没有标签承载能力 ⇒ 只走推送面。

高基数控制（节点侧 + 控制面双侧强制）：

| 上限 | 位置 | 配置 / 常量 | 缺省 | 作用 |
| --- | --- | --- | --- | --- |
| 每窗口每指标条数 | 节点侧 | `control_plane.process_top_k_top_n` | 10（硬上限 50） | 上报条数 |
| 单快照条数 K | 控制面摄取 | `toptelemetry.DefaultTopK` | 10（单快照硬上限 200，超出计 `snapshot_truncated`） | 超出按值降序截断并计 `over_k` |
| 序列基数 | 控制面摄取 | 单 agent 1000 / 全局 20000 | `DefaultMaxSeriesPerAgent` / `DefaultMaxSeriesGlobal` | 超限拒绝 / 淘汰最旧并计数 |
| 每次查询返回序列数 | 控制面查询 | `k` 参数（`toptelemetry.MaxQueryK`） | 10（上限 100） | 查询结果有界；窗口内取数上限 10000 点且**最新优先**，超出的旧点不参与聚合 |
| 采集周期（秒） | 节点侧 | `control_plane.process_top_k_interval_sec` | 60（最小 30） | 与主机指标面分开周期 |
| 单次扫描进程数 | 节点侧 | `control_plane.process_top_k_max_processes` | 4096 | 防 /proc 遍历风暴 |

容量口径：1000 节点 × 2 指标 × Top-10 × 60s ≈ **+2.9% 样本/日**（相对
《遥测存储设计》§4 的 11.52 亿样本/日基线）⇒ 默认关闭、按需开启。

### 旧 TCP 模式（legacy）

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `legacy_small_data_total` | counter | `event` | 小数据上报器：`sent/ack_success/ack_fail/retry/drop/queue_drop` |
| `legacy_small_data_queue_depth` | gauge | – | 待发队列深度 |
| `legacy_large_data_total` | counter | `event` | 大数据会话：`session_started/finished/failed`、`oversize_dropped`、`frames_resent`、`restart_received` |

> 计数随连接代际（epoch）重置，Prometheus 按 counter reset 语义正常处理。

## 性能与开销设计

对齐华佗「eBPF 开销 <1%」的思路，agent 侧按数据温度分三档：

1. **热路径（事件式）**：控制面请求、命令/运维结果、遥测上传——只做
   Counter 原子自增与 Histogram `Observe`，无锁竞争面、无新增 goroutine、
   无每事件分配。按 agent 实际负载（控制面请求 ≤ 数次/秒）估算，CPU 占用
   为微秒级/秒，可忽略。
2. **冷路径（拉取式）**：遥测快照、outbox（SQLite 计数）、插件状态、队列
   深度、主机 /proc——**仅在 scrape 时执行**，平时零成本。单轮全量 Collect
   实测远低于 1ms（`TestCollectorsAreCheap` 护栏：100 轮 < 2s 即失败）。
   30s 抓取间隔下，指标面自身开销 < 0.01% CPU。
3. **推送面（60s 周期）**：`agent_*` 自样本复用既有 `enable_metrics` 上传
   循环，每轮多 4~8 个样本（进程 RSS/CPU/uptime + 管道自监控），相对既有
   主机样本（12 个）增幅 <60%，对 `maxBatch=5000` 的服务端上限无感。

**基数预算**：静态枚举全部收敛（op 14、result 6、tier 3、state 7、event 12、
插件名 = 配置条目数）。单实例系列数 ≈ 250 + 9×插件数，与实例规模线性但
常数极小；**pid、路径、任务 id、错误串一律不进指标**（这些维度走日志与
事件遥测）。

**资源上限**：无后台采集协程（复用既有循环）；scrape 分配为文本渲染量级
（KB 级）；端点 `ReadHeaderTimeout=5s` 防慢速占用；bind 失败、/proc 缺失、
非 Linux 均为显式降级（缺系列或 0 值），不影响 agent 主职责。

**与华佗的差异**：华佗在内核侧（eBPF map）做聚合以服务海量节点；agent 的
指标是进程自身状态，聚合发生在 Prometheus 服务端，因此本地只保留「计数 +
快照」两种形态，不做本地降采样。

## 采集面指标字典（manage-plugins/docs/metrics-help.csv）

上面的清单只覆盖 agent **自监控面**；插件推送到控制台的**采集面**指标
（os-monitor / kernel-monitor 等）的单位与语义标注在机器可读的
[manage-plugins/docs/metrics-help.csv](https://github.com/tuxbuddy/manage-plugins/blob/main/docs/metrics-help.csv)（已随插件迁到独立插件仓；manage-agent#76，对齐华佗
`docs/reference/metrics_help.csv` 的字段纪律）。列契约：

| 列 | 含义 | metricMeta 消费 |
| --- | --- | --- |
| `metric` | 指标名（与推送样本一致） | 路径参数 `{metric}` |
| `category` | `fixed`（计算值）/ `known-dynamic`（procfs 原始字段） | – |
| `type` | `gauge` / `counter`；**区间 Gauge 不能 `rate()`**，语义见 help | – |
| `scope` | `host` / `container` | – |
| `unit` | 单位（pages/KiB 等内核口径**如实不换算**） | `unit` |
| `help` | 英文 HELP | – |
| `description_zh` | 中文释义 | `description` |
| `source` / `reference` | 数据源路径 / 内核源码链接 | – |
| `name_zh` | 中文显示名 | `metrics_ch_name` |
| `group_name` / `group_ch_name` | 指标分组 | `group_name` / `group_ch_name` |

**对账门（CI，manage-plugins 仓）**：`os-monitor/collector/dictionary_test.go` 与
`kernel-monitor` 的字典测试双向校验——采集器夹具跑出的每个指标名
必须有字典行（新增指标忘补字典行即红），字典里的每行也必须能被采集器产出
（指标下线忘删行即红）。**采集面每个新指标 PR 必须带字典行。**

**meta 回填（#76 D3-A）**：`scripts/sync-metrics-meta.sh`（字典缺省位于兄弟仓 `${PLUGINS_DIR:-../manage-plugins}/docs/metrics-help.csv`，也可显式传 csv 路径）把本字典转换为
控制面 `PUT /api/v1/metrics/meta/:metric` 的回填载荷（JSONL，逐字段对齐
上表「metricMeta 消费」列），本脚本只生成本地载荷、不发请求不持凭据——
消费与执行留给运维侧（登录态/令牌由调用方注入）。

### 字段过滤器（include/exclude）

插件配置节 `filters`（key = 采集任务名）按正则裁剪指标名，控制动态字段
集的基数（实现落 `manage-plugins/sdk/matcher`，随 SDK 版本化，插件生态共用）：

```yaml
filters:
  cpu_usage:
    included: ["^cpu_usage$", "^user_usage$", "^system_usage$"] # 白名单，空=不限制
    excluded: ["^guest_"]                                      # 黑名单，命中即拒绝
```

语义：`included` 非空即白名单模式（必须命中其一）；`excluded` 命中一律
拒绝（**优先于 included**）；两者皆空 = 不过滤（既有采集器行为不变）。
新字段集（内核压力面）在代码里带**默认白名单精简集**，全集通过配置
`included: [".*"]` 显式打开；坏正则 fail-open（打日志、不裁剪），不让
配置错误打断采集。

## 告警示例

```yaml
- alert: AgentHeartbeatStalled
  expr: increase(manage_agent_control_plane_requests_total{op="heartbeat",result="success"}[10m]) == 0
  for: 5m
  labels: {severity: warning}
  annotations:
    summary: "agent {{ $labels.instance }} 心跳 10 分钟无成功"

- alert: AgentTelemetryDropping
  expr: increase(manage_agent_tlemetry_dropped_total[15m]) > 0
  labels: {severity: warning}
  annotations: {summary: "遥测丢弃 tier={{ $labels.tier }} reason={{ $labels.reason }}"}

- alert: AgentOutboxBacklog
  expr: manage_agent_outbox_entries{state="pending"} > 100
  for: 10m
  labels: {severity: warning}

- alert: AgentSelfUpdateFailing
  expr: increase(manage_agent_selfupdate_rounds_total{result="error"}[2h]) >= 3
  labels: {severity: warning}

- alert: AgentPluginCrashloop
  expr: manage_agent_plugin_state{state="crashloop"} == 1
  labels: {severity: critical}
```

## 已知边界（如实声明）

1. `agent_mem_used_bytes` / `agent_cpu_percent` 依赖 `/proc/self`（Linux）；
   非 Linux 环境只有 goroutines/uptime，控制台推送同理。
2. `outbox_entries` scrape 时执行 SQLite `COUNT`：outbox 有上限（10000 条）
   成本可忽略；未开启 `execute_commands/enable_ops` 时 outbox 不创建，系列缺席。
3. 遥测/命令队列等 source 随对应功能启动才注册——**系列缺席 = 功能未启用**，
   不是 0。Grafana 面板对缺席已做 `or vector(0)` 兼容。
4. 控制台推送的 `agent_*` 为扁平样本（无标签维度），细节以本页面抓取面为准。
5. ebpf-sensor / os-monitor 插件自身的观测数据走遥测管道（events/artifacts
   级）上控制面，不进本指标面——它们是独立进程，经 Unix socket 汇入。
