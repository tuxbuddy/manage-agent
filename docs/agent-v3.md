---
title: manage-agent 实施记录
status: implemented
---

# manage-agent 实施记录

本文档记录 manage-agent 当前代码落地形态，作为二次开发与排障的快速索引。
完整设计决策见 `docs/TMS开源方案.md` 与 `docs/architecture.md`；本文只讲
"代码现在长什么样、怎么跑起来、出事去哪里看"。

部署与运维请看配套文档：[deployment.md](./deployment.md)。

## 1. 代码结构

manage-agent 是一个单二进制进程，入口在 `agent/cmd/manage-agent/main.go`，
业务逻辑全部收敛在 `agent/internal/` 下。每个子包聚焦一个职责：

```
agent/
├── cmd/manage-agent/            # 进程入口（main.go）
├── etc/config.yaml.example   # 配置示例（DefaultConfig 缺省值对照，支持 ${VAR} 占位符）
├── Dockerfile                # 镜像构建（用于 deploy/docker-compose 侧车模式，可选）
├── internal/
│   ├── agentlog/             # 日志门面
│   ├── action/               # 运维动作执行：upgrade/restart/config/artifact
│   ├── cgroup/               # 自身资源限制
│   ├── config/               # 配置解析与热更新
│   ├── connector/            # TCP + mTLS 连接管理、断线重连
│   ├── data/                 # 采集数据上报（小包 / 大包分流）
│   ├── datachan/             # 创建unixsocket，接收插件数据并上报至后端服务
│   ├── filepull/             # 从 file-svc 拉取物料
│   ├── fingerprint/          # 主机指纹
│   ├── heartbeat/            # 心跳周期与上报
│   ├── plugin/               # 插件管理，负责拉起插件
│   ├── protect/              # 自保护（cgroup 封装 + 崩溃恢复）
│   ├── register/             # 首次注册 / 证书申请
│   ├── task/                 # 任务生命周期（ack / status_rpt）
│   ├── taskrunner/           # 任务调度与并发控制
│   └── upgrade/              # 热升级流程
├── scripts/
│   ├── build-tar.sh          # 打包离线安装包
│   ├── install.sh            # 一键安装
│   ├── manage-agent.service     # systemd unit
│   └── uninstall.sh          # 一键卸载
└── docs/
    ├── agent-v3.md           # 架构与运行时模型
    └── deployment.md         # 部署与运维手册
```

## 2. 启动流程

`main.go` 按固定顺序拉起各子系统。任何一步失败即日志打印并退出，
由 systemd（或其它 supervisor）负责拉起：

1. 解析 `-config` 参数（缺省 `etc/config.yaml`）→ `config.Load()` 经 oekit YAML 加载合并 `DefaultConfig()` 缺省值（支持 `${VAR}` 展开）；
2. `agentlog.Init()` 初始化 zap logger；
3. `protect.Protect(/opt/manage-agent)` 给安装目录加 `chattr +i`；
4. 若 `cgroup.enabled=true`，`cgroup.Apply()` 写入 cpu/memory 配额；
5. `connector.New()` 构造 TCP+mTLS 客户端；`NewReconnector()` 接管断连重连；
6. 若本机还没客户端证书（首次上线），`register.Execute()` 交换 CSR
   并落盘证书，然后以 mTLS 重连；
7. `heartbeat.New().Start()` 周期发 HEARTBEAT（默认 60s）；
8. 小数据 `data.Reporter` + 大数据 `data.LargeReporter` 起来；
   `connector.Dispatcher` 登记它们的入站帧 handler；
9. 启动 `dispatcher.ReadLoop`：每收到一帧分发给对应 handler；
10. 拉起datachan，`dataChanServer := dc.NewServer(UnixSocketPath, log, reporter)`用于接收插件上报数据；
11. 拉起插件管理器，`pluginManager, pluginErr := plugin.NewPluginManager(cfg, log)`；
12. 可选 `data.Collector`：内置演示采集器，默认关闭；
13. 阻塞等待 SIGINT/SIGTERM，收到后优雅关闭。

```mermaid
sequenceDiagram
    participant A as manage-agent
    participant G as gateway
    A->>G: TCP 连接（含 mTLS 握手 / 首次注册走普通 TLS + CSR）
    G-->>A: TLS 握手完成
    A->>G: REGISTER（仅首次，携带 uuid/ip/mac）
    G-->>A: REGISTER_RESP（下发 agent_id + 客户端证书）
    loop 每 HeartbeatInterval
        A->>G: HEARTBEAT
    end
    A->>G: DATA_SMALL / DATA_BIG_*（按需）
    G-->>A: TASK_PUSH(Envelope{kind, task_id, payload})
    A->>A: action.Router 按 kind 分派到对应执行器
    A->>G: TASK_STATUS_RPT（最终 Report）
```

## 3. 上行三件套（register / heartbeat / data）

三条上行链路使用不同帧类型，但共享同一条 `connector.Connector` 连接：

| 通道 | 帧类型 | 触发时机 | 载荷 |
|---|---|---|---|
| `register` | `REGISTER` / `REGISTER_RESP` | 进程启动、尚无客户端证书时一次性 | CSR + 机器指纹（uuid/ip/mac） |
| `heartbeat` | `HEARTBEAT` | 周期，默认 60s（`heartbeat_interval_sec`） | 空 payload，仅保活 + 让 gateway 刷新 online |
| `data` 小包 | `DATA_SMALL` / `DATA_SMALL_RESP` | 业务调用 `Reporter.Report(...)` 即发 | 任意字节，最大 8MB 单帧 |
| `data` 大包 | `DATA_BIG_NEW / CHUNK / END / ACK / ERR` | 业务调用 `LargeReporter.Report()` 且载荷超阈 | 分片协议见 `docs/large-data-pull-protocol.md` |

`data.Reporter` 维护小包 ACK；`data.LargeReporter` 独立维护分片会话，
会话状态落 SQLite (`<data_dir>/ongoing.db`)，进程重启后 `Resume()` 续跑。

## 4. 下行任务执行（Envelope 分派）

gateway → agent 的任务入口是 `TASK_PUSH` 帧，payload 是 `action.Envelope`
（JSON），字段：`{kind, task_id, category, payload}`。`action.Router`
按 `kind` 分派到各执行器：

| kind | 执行器 | 步骤摘要 | 最终 Report 字段 |
|---|---|---|---|
| `upgrade` | `upgrade.Upgrader` | CheckVersion → Download → Verify(MD5) → Replace → Report + Exit | `status / version / md5 / reason / detail / replaced_at` |
| `file_pull` | `filepull.FilePuller` | 请求元数据 → 分块下载到 `dst_path` → Verify(MD5) → Report | `status / reason / detail` |
| `run_artifact` | `taskrunner.Runner` | 下载 tar.gz → MD5 校验 → Unpack → 执行 `sh run.sh "$ARGS_B64"`（把 publish 的 `args_b64` 原值作为唯一位置参数 `$1`，由脚本内部自行 `base64 -d "$1"` 取真实 payload；空串时不传位置参数） → Report | `status / exit_code / output_preview / output_ref / error_code` |
| `exec_cmd` | — | **未装配**，Router 直接回 `ReasonInternal` | 见 §8 |

每个执行器在独立 goroutine 中跑；`upgrade` 在 Router 层用
`upInFlight` 原子标记强制串行（同一时刻只允许一次升级）。

## 5. 本地持久化

manage-agent 在 `data_dir`（默认 `/opt/manage-agent/data`）下维护三类数据：

| 路径 | 用途 | 清理策略 |
|---|---|---|
| `data_dir/ca.crt` | Gateway CA，首次注册前由安装包预置 | 升级保留 |
| `data_dir/client.crt` `data_dir/client.key` | 注册返回的客户端证书，用于后续 mTLS | 生命周期与 agent_id 绑定 |
| `data_dir/ongoing.db` | 大数据上报的分片会话状态（SQLite WAL） | 进程启动时 `Resume()`；会话自然终结或 TTL 过期后自动清理 |
| `/var/lib/manage-agent/tasks/<task_id>/work/` | `run_artifact` 解压目录 | 任务终态后由 `taskrunner.cleaner` 异步回收 |

## 6. 配置要点

`etc/config.yaml.example` 是开箱即用的配置示例（搭配 `DefaultConfig()` 缺省值）；关键字段：

- `heartbeat_interval_sec`：心跳间隔，默认 60；
- `data_dir`：运行时数据根目录（证书、state、outbox 等）；
- `cgroup.*`：自身资源限额，默认关闭；生产环境建议开启防 OOM 连锁；
- `log.level` / `log.output`：`debug/info/warn/error`；`stdout` 或文件路径；
- `control_plane.*`：HTTP 控制面（唯一模式），`enabled` 必须为 true，证书/令牌/命令与运维开关见示例；
- `plugins_conf_dir`、`metrics.*`、`persistence.*`、`telemetry.*`、`self_update.*` 等见示例。

配置加载走 `github.com/oekit/core/config`：`DefaultConfig()` 预填缺省值、YAML 显式值覆盖，支持 `${VAR}` / `${VAR:default}` 环境变量展开；`-config` 缺省 `etc/config.yaml`。字段→结构体的完整映射在 `internal/config/config.go`。

## 7. 观测与诊断

manage-agent 使用 zap 结构化日志，关键字段固定命名便于 grep：

| 字段 | 语义 | 典型来源 |
|---|---|---|
| `agent_id` | 注册返回的唯一 ID（uint64） | 启动后每条上行日志 |
| `task_id` | 下发任务 ID | `action.Router` / 各执行器 |
| `seq` | 帧 SeqID | 帧收发日志 |
| `kind` | Envelope.kind | `task_push received` |
| `error_code` | 标准错误码（`E_DOWNLOAD` 等） | `taskrunner` 终态 |
| `status` | 终态字符串（`SUCCESS / FAILED / CANCELED`） | Report 上报 |

常见现象速查：

- **连不上 Gateway**：日志 `reconnect attempt` + 原始 err → 见部署手册 §6；
- **注册返回 `registration failed`**：Gateway 侧看 CSR 处理日志；
- **任务长时间不终态**：grep 对应 `task_id`，看停留在哪个步骤；
- **大数据上报卡住**：`ongoing.db` 里查 session_id 的 state 字段。

## 8. 已知局限与后续演进

- **`action.Router` 未接线进 `main.go`**：当前 main 只启动 heartbeat/data
  两条上行链路；TASK_PUSH 分派路径已在 `action/`、`upgrade/`、
  `filepull/`、`taskrunner/` 下完整实现并通过单测，但尚未在入口处
  组装 `NewRouter(...)` 并 `Register(dispatcher)`。生产启用时在
  `main.go` 第 8 步之后插入 Router 装配即可。
- **`exec_cmd` 执行器未实现**：Router 分派到 `exec_cmd` 时直接以
  `ReasonInternal` 回报；后续 change 补齐。
- **v2 过渡桩代码**：`internal/task/runner.go`、`internal/filepull/puller.go`
  内残留若干老路径的代码，与当前 `taskrunner` / `filepull` 并存但
  不在主路径上，计划在独立 change 中清理。

## 9. 首次注册的指纹探测策略

`main.go` 在进入注册分支后（仅首次启动、尚无 `client.crt` 时）调用
`agent/internal/fingerprint.Detect`，从本机网卡挖出一对 `(IPv4, MAC)` 填入
REGISTER 帧。选卡规则按瀑布式优先级执行：

1. `fingerprint.prefer_iface` 配置的网卡（若存在、UP、有合法 IPv4 与 MAC）；
2. 否则按 `net.Interfaces()` 顺序选中第一张 RFC1918 / RFC6598 CGNAT 范围内
   的 UP 网卡；
3. 仍无 → 退而选中第一张拥有任意非回环 IPv4 的 UP 网卡，并打 WARN 日志
   提示运维核对白名单口径；
4. 全部不满足 → fatal，不留任何退化为 `0.0.0.0` 继续注册的路径。

选卡主键始终是 `(IPv4, MAC)`。选定网卡后，探测器从同一张网卡的
`Addrs()` 中按 "ULA (`fc00::/7`) → GUA 兜底" 的瀑布附带取一个合法 IPv6，
排除 `::1` / `::` / `fe80::/10` / `::ffff:0:0/96` / `::/96` / `ff00::/8`；
同卡无合法 v6 时指纹结构中 `IPv6` 留空串，不视为探测失败。

**IPv6 当前仅探测 + 写日志，不经 REGISTER 帧上报；上报能力留待后续 change
联动修改 `common.proto` 与 asset-manager**。启动成功时会打出一行
INFO 日志：

```
fingerprint detected  iface=eth1 ip=192.168.1.5 ipv6=fd00::1 mac=aa:bb:cc:dd:ee:01
```

其中 `ipv6=""` 表示该网卡未探测到合法 IPv6，属正常态。服务器无需特别处理。
