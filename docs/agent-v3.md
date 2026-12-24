---
title: manage-agent 实施记录
status: implemented
---

# manage-agent 实施记录

本文档记录 manage-agent 当前代码落地形态，作为二次开发与排障的快速索引。
部署与运维请看配套文档：[deployment.md](./deployment.md)。

> **架构口径（2026-12-24）**：旧 gateway / TCP 帧协议模式已随服务端兼容面下线移除
> （manage-agent#124）。agent 只有一种控制面通信方式：HTTP(S) 直连 `manage-service`，
> 且 `control_plane.enabled` 必须为 `true`（为 `false` 时进程启动即报错退出）。

## 1. 代码结构

manage-agent 是一个单二进制进程，入口在 `cmd/manage-agent/main.go`，
业务逻辑全部收敛在 `internal/` 下。每个子包聚焦一个职责：

```
manage-agent/
├── cmd/
│   ├── manage-agent/            # 进程入口、启动对账、热配置登记
│   └── agent-releasesign/       # 发布清单签名工具
├── etc/config.yaml.example      # 配置示例（支持 ${VAR} 占位符）
├── Dockerfile                   # 镜像构建
├── internal/
│   ├── agentlog/                # 日志门面
│   ├── cgroup/                  # 自身资源限制
│   ├── config/                  # 配置解析、Applier 与热更新登记
│   ├── datachan/                # 创建 Unix socket，接收插件数据
│   ├── edge/                    # 离线探测与离线自治
│   ├── heartbeat/               # 心跳周期
│   ├── httpreport/              # HTTP 控制面：注册/心跳/仓库/命令/运维/指标/清单/终端/K8s/诊断
│   ├── k8sreport/               # K8s 元数据采集上报
│   ├── metrics/                 # 本地 Prometheus 指标面
│   ├── outbox/                  # 命令/运维/诊断结果本地持久化与补发
│   ├── plugin/                  # 插件管理，负责拉起插件
│   ├── protect/                 # 写保护窗口（chattr +i 条件开窗）
│   ├── reconcile/               # 声明式配置对账（历史 TCP 模式组件，当前未接线）
│   ├── selfupdate/              # 独立自助升级通道
│   ├── sensorline/              # 内核观测（eBPF Sensor）调度
│   ├── taskrunner/              # 任务调度与并发控制
│   ├── upgrade/                 # 升级执行、回滚与验签
│   └── version/                 # 版本信息
├── scripts/
│   ├── build-tar.sh             # 打包离线安装包
│   ├── install.sh               # 一键安装
│   ├── manage-agent.service     # systemd unit
│   ├── fetch-plugins.sh         # 拉取/定位独立插件仓（tuxbuddy/manage-plugins）
│   ├── migrate-to-manage-agent.sh # 存量节点迁移
│   ├── sync-metrics-meta.sh     # 同步控制面指标元数据（指标名/帮助文案）
│   ├── ci/                      # CI 辅助脚本（compat 矩阵 / license 检查 / stub 控制面）
│   └── uninstall.sh             # 一键卸载
└── docs/
    ├── agent-v3.md              # 本文档
    ├── deployment.md            # 部署与运维手册
    ├── config-apply.md          # 历史 TCP 配置下发设计记录
    ├── metrics.md               # 指标面说明
    └── ...
```

## 2. 启动流程

`main.go` 按固定顺序拉起各子系统。任何一步致命失败即日志打印并退出，
由 systemd（或其它 supervisor）负责拉起：

1. 初始化安装目录与 `var/` 目录；解析 `-config`（缺省 `etc/config.yaml`）、`-version` 与 `-v`（短版本）；
2. `config.Load()` 经 oekit YAML 加载合并 `DefaultConfig()` 缺省值（支持 `${VAR}` 展开与缺省值语法）；
3. `agentlog.Init()` 初始化结构化日志；
4. 若 `metrics.enabled=true`，启动本地 Prometheus 指标面（缺省 `127.0.0.1:19714`）；
5. 构造配置 `Applier` 与节点本地策略引擎 `policy.New`；
6. 若 `cgroup.enabled=true`，`cgroup.Apply()` 写入 cpu/memory 配额；
7. 注册信号处理（SIGINT/SIGTERM）；
8. 启动期对账与自助升级自愈：
   - `reconcileLegacyUpgrades` / `reconcileTaskUpgradePending` 结清上次升级留下的 pending；
   - `startSelfUpdate` 起自助升级通道（含启动自愈、回滚与熔断）；
   - `startSelfUpdateReporter` 起自助升级事件补报；
9. 校验 `control_plane.enabled`：为 `false` 直接报错退出（旧 TCP 模式已移除）；
10. 拉起插件管理器（`plugin.NewPluginManager`），插件启动由 HTTP runner 在数据 socket 就绪后触发；
11. `httpreport.Run(...)` 进入 HTTP 控制面主循环：注册/身份恢复 → 心跳与各后台环 → 阻塞至退出。

```mermaid
sequenceDiagram
    participant A as manage-agent
    participant S as manage-service
    A->>S: POST /api/v1/agents/register（X-Register-Token）
    S-->>A: agent_id + per-agent 令牌（+ 客户端证书）
    loop 每 heartbeat_interval_sec
        A->>S: POST /api/v1/agents/:id/heartbeat（X-Agent-Token）
    end
    par 仓库配置
        A->>S: GET /api/v1/agents/:id/repository-configs
        A->>S: POST .../repository-configs/:did/ack
    and 命令 / 运维 / 诊断 / 终端任务
        A->>S: GET .../command-tasks | ops-tasks | diagnosis-tasks | terminal-work
        A->>S: POST .../:id/result（终端为 terminal-output）
    and 指标 / 清单 / 插件数据 / K8s / Top-K
        A->>S: POST .../metrics | inventory | plugin-data | k8s-resources | topk
    end
```

## 3. HTTP 控制面通信

控制面端点全部位于 `<control_plane.base_url>/api/v1/agents/...`，请求携带 per-agent 令牌
（`X-Agent-Token`）；控制面签发客户端证书时自动切换 mTLS。主要通道：

| 通道 | 端点 | 触发时机 | 说明 |
|---|---|---|---|
| 注册 | `POST /api/v1/agents/register` | 首次启动（state 无身份）或 401 后重注册 | 携带机器身份与 `X-Register-Token`；返回 agent_id、令牌，配置 CA 时签发客户端证书（CN=agent_id） |
| 心跳 | `POST /api/v1/agents/:id/heartbeat` | 周期（缺省 60s，最小 5s） | 报版本、配置版本、运行状态与离线观测 |
| 仓库配置 | `GET .../repository-configs` + `POST .../:did/ack` | 周期轮询 | `apply_repositories: true` 时按白名单落盘并执行 `dnf makecache` / `apt-get update` |
| 命令任务 | `GET .../command-tasks` + `POST .../:aid/result` | `execute_commands: true` 时轮询 | worker 池执行，支持本地策略裁决与结果 outbox |
| 运维任务 | `GET .../ops-tasks` + `POST .../:tid/result` | `enable_ops: true` 时轮询 | `upgrade` / `config_push` / `config_fetch` / `restart` / `run_artifact` / `package_install` / `file_pull` / `plugin_action`，逐项开关 |
| 远程终端 | `GET .../terminal-work` + `POST .../terminal-output` | `execute_commands` 与 `enable_terminal` 同时开启 | 会话式行级 shell（非 PTY），轮询间隔 `terminal_poll_interval_ms`，实际生效状态随心跳上报（`terminal_enabled`） |
| 指标/清单 | `POST .../metrics`、`POST .../inventory` | 周期（缺省 60s / 6h） | `enable_metrics` / `enable_inventory` 控制 |
| 进程 Top-K | `POST .../topk` | `enable_process_top_k: true` 时周期（缺省 60s，最小 30s，默认关闭） | 进程级 Top-K 快照（`top_n` 缺省 10），指标名带控制面保留前缀 `topk.` |
| 物料 | `GET .../artifacts/:id/download`、`POST .../artifacts` | 运维任务执行中按需 | 下载控制面物料；`file_pull` 把本地文件上传到控制面物料 CAS |
| 中继证书 | `GET .../relay-certificates/:certID` | `plugin_action` 配置 relay 插件且携带 `certificate_id` | 证书包（CA / 证书 / 私钥 / CRL）写入 `<data_dir>/relay/tls/`（目录 0700、文件 0600），CRL 每 30s 刷新 |
| 插件数据 | `POST .../plugin-data` | 插件经 Unix socket 上报后转发 | socket 路径 `control_plane.plugin_socket`（缺省 `/opt/manage-agent/var/chan.sock`） |
| K8s 资源 | `POST .../k8s-resources` | 周期（`k8s.report_interval_sec` 缺省 300s） | `k8s.*` 系列开关 |
| 诊断任务 | `GET .../diagnosis-tasks` + `POST .../:tid/result` | 周期轮询 | 只读诊断与 Sensor 采集 |

启动注册判定（issue #67）：
- state 缺身份（新装/损坏）→ 必须注册，指数退避阻塞至成功或收到退出信号；
- state 完整但控制面要求 mTLS 签发（`client_cert_issuer` 非空）且本地没有客户端证书 → 后台注册换证书，不阻塞心跳；
- 运行期心跳/仓库循环收到 401 → `ensureRegistered` 去重重注册；
- 注册令牌为空时首次注册直接报错（`register_token is required`）。

## 4. 本地持久化

manage-agent 在 `data_dir`（默认 `/opt/manage-agent/data`）下维护：

| 路径 | 用途 | 说明 |
|---|---|---|
| `http-agent-state.json` | agent_id 与 per-agent 令牌 | 重启后直接复用，不重复注册 |
| `client.crt` / `client.key` | 控制面签发的客户端证书 | mTLS 使用；缺失且需要时触发重注册 |
| `ca.crt` | 控制面 CA | `control_plane.ca_file` 留空时自动探测 |
| `report_outbox.db` | 命令/运维/诊断结果持久化补发（SQLite WAL） | 断线/重启后按三元组幂等补投 |
| `telemetry/spool/` | 遥测 events / artifacts 磁盘 spool | 容量、保留期、补发限速由 `persistence.telemetry_spool.*` 控制 |
| `relay/tls/` | relay 插件的中继证书包 | `ca.crt` / `relay.crt` / `relay.key` / `crl.pem`（目录 0700、文件 0600）；由 `plugin_action` 拉取后写入 |
| `selfupdate/` | 自助升级 journal（`journal.jsonl`）、pending（`pending.json`）、blocked（`blocked.json`） | 本地先写、断网不丢；事件可补报控制面 |
| `upgrade-events.jsonl` | 控制面升级通道审计流水 | 替换、回滚、确认记录 |
| `<data_dir>/tasks/`、`artifacts/` | 任务与制品工作目录 | 由 TTL 清理器回收 |

## 5. 配置要点

`etc/config.yaml.example` 是配置示例（搭配 `DefaultConfig()` 缺省值）；关键字段：

- `heartbeat_interval_sec`：心跳间隔，默认 60；
- `data_dir`：运行时数据根目录（身份、证书、outbox 等）；
- `cgroup.*`：自身资源限额，默认关闭；生产环境建议开启防 OOM 连锁；
- `log.level` / `log.output`：`debug/info/warn/error`；`stdout` 或文件路径；
- `control_plane.*`：HTTP 控制面（唯一模式），`enabled` 必须为 `true`，地址/令牌/证书与命令、运维开关见示例；
- `plugins_conf_dir`、`policy.*`（节点本地策略引擎，命令/运维先经本地裁决）、`metrics.*`、`persistence.*`、`telemetry.*`、`edge.*`、`k8s.*`、`self_update.*` 等见示例。

配置加载走 `github.com/oekit/core/config`：`DefaultConfig()` 预填缺省值、YAML 显式值覆盖，支持 `${VAR}` / `${VAR:default}` 环境变量展开；`-config` 缺省 `etc/config.yaml`。字段→结构体的完整映射在 `internal/config/config.go`。

## 6. 观测与诊断

manage-agent 使用结构化日志，关键字段固定命名便于 grep：

| 字段 | 语义 | 典型来源 |
|---|---|---|
| `agent_id` | 注册返回的唯一 ID（uint64） | 注册与各上行日志 |
| `task_id` | 下发任务 ID | 命令/运维/诊断任务执行 |
| `kind` | 运维任务类型 | `ops` 任务执行 |
| `error_code` | 标准错误码（`E_DOWNLOAD` 等） | `taskrunner` 终态 |
| `status` | 终态字符串（`SUCCESS / FAILED / CANCELED`） | 任务结果上报 |

常见现象速查：

- **连不上控制面**：日志出现控制面请求失败并退避重试 → 检查 `control_plane.base_url`、网络与 TLS（部署手册 §6.1）；
- **TLS / mTLS 失败**：检查 `control_plane.ca_file` / `data/ca.crt` 与客户端证书（§6.2）；
- **注册被拒**：日志 `registration failed: …` / 401/403 → 核对 `register_token`（§6.3）；
- **任务长时间不终态**：grep 对应 `task_id`，看停留在哪个步骤；控制面未收到结果时查 `report_outbox.db` 与 outbox 补发日志（§6.4）；
- **指标抓取**：`curl http://127.0.0.1:19714/metrics`（`metrics.listen` 缺省回环）。指标族包括插件守护进程快照（`manage_agent_plugin_enabled` / `plugin_state` / `plugin_restarts_total` / `plugin_last_run_timestamp_seconds`，由插件管理器快照驱动）与主机采样（`manage_agent_host_*`，`metrics.host=true` 时 scrape 现场读 `/proc`）；完整清单见 [metrics.md](./metrics.md)。

## 7. 升级通道

- **控制面 ops `upgrade`**：`control_plane.enable_ops` 与 `allow_upgrade` 同时开启；从控制面下载制品并按配置验签（sha256 必填，配置公钥后强制 ed25519），替换后退出由 systemd 拉起（见 `docs/upgrade-signature-rollback.md`）。
- **独立自助升级（self-update）**：`self_update.*`；自己拉清单、ed25519 验签、ELF 形态校验、替换、失败自动回滚与熔断；不依赖控制面任务或 SSH，仅 systemd 直装形态可用（容器形态恒拒绝）。
- 两条通道**不要同时开启**（都会替换同一个二进制）。

## 8. 已知边界与历史说明

- **旧 gateway / TCP 帧模式已删除**（manage-agent#124）：`gateway_addrs`、`internal/protocol` 帧编解码及其启动分支均已移除；存量配置里残留的 `gateway_addrs` 会被配置加载器忽略（非严格模式），但不再有任何作用。
- **`internal/reconcile` 为历史组件**：它服务的 `CMD_CONFIG_PUSH` 来自已下线的 TCP 模式，当前 HTTP 主路径不启动对账器；配置变更需修改 `config.yaml` 后重启（`docs/config-apply.md` 仅作历史设计记录）。
- **远程终端为行级 shell**：不支持 vim/top 等全屏交互程序；控制面 30 分钟无活动自动关闭会话。
- **插件体系**：插件仓已拆到 [tuxbuddy/manage-plugins](https://github.com/tuxbuddy/manage-plugins)，宿主经 Go modules 依赖其共享库，插件二进制与清单按 `PLUGINS_VERSION` 拉取。
- **指标面遗留收集器**：`internal/metrics` 中 `legacy_small_data_*` / `legacy_large_data_*` 两个收集器源自旧 TCP 上报通道，当前无数据源接线（对应 `Set*Source` 无人注册），`/metrics` 输出为空；仅为兼容保留，可在后续清理。

## 9. 注册身份采集

`httpreport.CollectIdentity`（`internal/httpreport/collect.go`）在启动时采集节点身份并随注册请求上报：

1. 节点唯一标识按序读取 `/etc/machine-id`、`/var/lib/dbus/machine-id`、`/sys/class/dmi/id/product_uuid`；全部不可用时由 `sha256(hostname|MAC)` 派生稳定 ID（非 Linux/容器场景）；
2. IP/MAC 取第一块 UP、非 loopback 且带 MAC 的网卡（IPv4 优先，无 IPv4 时回退首个非 link-local 地址）；没有可用网卡时报错 `collect identity: no non-loopback interface with a MAC address` 并退出；
3. 同时上报 hostname、`/etc/os-release` 解析出的发行版名/家族/版本、内核版本（`/proc/sys/kernel/osrelease`）、设备类型（physical / virtual / unknown）、架构与 agent 版本。
