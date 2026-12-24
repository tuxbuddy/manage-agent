> 受管节点 agent，与 `manage-service`（控制面）、`manage-frontend`（管理台）组成三件套。

# manage-agent — 主机采集与执行 Agent

`manage-agent` 是部署在每一台受管主机上的**唯一进程**，既是数据采集器也是任务执行器。它与 `gateway` 之间通过 TCP + mTLS 长连接保持双向通信，负责把本机指标 / 资产 / 事件推送给后台，同时接受升级、配置下发、物料拉取、重启等运维指令并回报结果。

> **产品定位**：**通用 Linux 系统观测 Agent**（TuxBuddy Manage 产品线节点面）——常驻系统采集（含 eBPF Sensor 内核观测）+ 受控系统运维。组织定位见 [TuxBuddy#8](https://github.com/TuxBuddy/TuxBuddy/issues/8)。

## 仓库结构与运行时标识

- **模块划分**：主模块 `github.com/tuxbuddy/manage-agent`；插件（SDK / protocol / bpfevent / policy / 内置插件）已拆到独立仓库 [tuxbuddy/manage-plugins](https://github.com/tuxbuddy/manage-plugins)，宿主通过 Go modules 依赖其共享库（钉发布版本），插件二进制与清单按 `PLUGINS_VERSION`（缺省 `v0.2.0`）从该仓构建。
- **协议自维护**：帧编解码在 `internal/protocol`；protobuf 契约（`.proto` 与生成代码）在插件仓 `manage-plugins/protocol`，宿主与插件经模块版本共享同一份契约。
- **运行时标识**：二进制名 `manage-agent`、安装目录 `/opt/manage-agent`、systemd 单元 `manage-agent.service`、数据目录 `/opt/manage-agent/data`。
- **存量节点升级**：从旧版安装就地迁移用 `scripts/migrate-to-manage-agent.sh`——它会停用旧单元、搬迁安装目录并改写配置路径，agent 身份与证书保持不变，控制面上仍是同一个节点。
- **多发行版适配**：Debian/RHEL 两系采集、cgroup v1/v2、dash/busybox 脚本插件、静态构建，明细见 `docs/deployment.md`。



## HTTP 控制面模式（manage-service，新增）

`control_plane.enabled: true` 时 agent 不再连接旧 gateway / TCP 帧协议，而是走 HTTP 直连 `manage-service`：

- **注册**：`POST /api/v1/agents/register`，携带一次性注册令牌（`X-Register-Token`）或共享令牌；
  服务端签发 per-agent 接入令牌，并在配置了 CA 时一并签发客户端证书（CN=agent_id）。
- **心跳**：`POST /api/v1/agents/:id/heartbeat`，使用 per-agent 令牌（`X-Agent-Token`）。
- **仓库配置**：`GET /api/v1/agents/:id/repository-configs` 拉取期望状态；
  `apply_repositories: true` 时按白名单落盘 `yum.repos.d` / `pki/rpm-gpg` / `sources.list.d` / `keyrings`，
  执行 `dnf makecache` / `apt-get update` 并 ack。
- **命令任务**：`GET /api/v1/agents/:id/command-tasks` 拉取并租用命令，执行后
  `POST .../command-tasks/:action_id/result` 回传退出码与输出。命令执行默认**关闭**，
  需要 `execute_commands: true`；执行在独立 worker 池中进行，不阻塞心跳，超时按进程组清理。
- **远程终端**：`GET /api/v1/agents/:id/terminal-work` 拉取活跃会话与未投递输入，
  `POST .../terminal-output` 回传输出片段与 shell 退出状态。默认**关闭**，
  需要 `execute_commands` 与 `enable_terminal` 同时为 true；agent 侧为每个会话维持一个
  持久 shell 进程（`/bin/bash` 优先），轮询周期 `terminal_poll_interval_ms`（缺省 300ms）。
  会话式 shell（行级），不支持 vim/top 等全屏交互程序；控制面 30 分钟无活动自动关闭会话，
  输入/输出与会话记录保留 7 天。
- **身份持久化**：`<data_dir>/http-agent-state.json` 保存 agent_id 与令牌；证书默认写到
  `<data_dir>/client.crt|client.key`，重启后直接复用，不再重复注册。

```yaml
gateway_addrs: []
data_dir: /opt/manage-agent/data
control_plane:
  enabled: true
  base_url: https://control.example.com:18081
  register_token: "mrt_xxx"          # 控制台签发的是一次性令牌；共享模式下填 AGENT_REGISTER_TOKEN
  ca_file: /etc/manage-agent/ca.crt     # 校验控制面 TLS；首装也可由注册响应下发
  # client_cert_file: /opt/manage-agent/data/client.crt
  # client_key_file:  /opt/manage-agent/data/client.key
  heartbeat_interval_sec: 60
  apply_repositories: false          # 首次接入建议 false，确认配置后再开启
  execute_commands: false            # 远程命令执行默认关闭；确认控制面鉴权后再开启
  enable_terminal: false             # 远程终端（会话式 shell）；需 execute_commands 同时为 true
  terminal_poll_interval_ms: 300     # 终端输入/输出轮询周期（毫秒，最小 100）
  command_poll_interval_sec: 5       # 命令任务轮询周期（最小 2 秒）
  command_workers: 2                 # 并发执行数（1~8）
  # command_work_dir: /opt/manage-agent/data
  # command_max_output_bytes: 262144
```

mTLS 监听器（manage-service 侧）与客户端证书签发见 `manage-service/README.md` 的 agent 配置项。

## 角色与边界

- **上游**：仅连接 `gateway`；**不直连** 任何其他后台服务。
- **下游**：操作系统本体（进程、文件、cgroup、网络）。
- **协议**：自研帧协议（长度前缀 + 类型标识 + payload），详见 `../pkg/protocol/`。
- **不承担**：任何服务端逻辑；Agent 只是"听话的执行器 + 诚实的采集器"。

## 拓扑

```
   ┌──────────────── CVM 内部（主机侧） ──────────────┐
   │                                                  │
   │     本机 OS  ──采集──▶  [ manage-agent ]  ◀──指令── │
   │                            │  ▲                  │
   └────────────────────────────┼──┼──────────────────┘
                                │  │
                                ▼  │  TCP + mTLS (TLS 1.3, 自定义帧)
                              ┌────┴───┐
                              │ gateway│
                              └────────┘
```

## 关键特性

- **双向长连接**：支持心跳保活、服务端主动推送；断链自动重连（指数退避）。
- **mTLS 身份**：首次启动向 `asset-manager` 发起注册 + 证书签发；后续连接全部携带客户端证书。
- **自保护**：使用 Linux cgroup 限制自身的 CPU / 内存占用，避免"运维代理反而成为事故源头"。
- **热升级**：收到 `ACTION_UPGRADE` 后拉取新版本二进制、优雅退出、由 systemd 拉起新进程。
- **自助升级**：独立通道 —— agent 自己拉版本清单（sha256 必填 + ed25519 验签 + ELF 形态校验），自主替换二进制，失败自动回滚并熔断；不依赖控制面任务，也不依赖 SSH，仅 systemd 直装形态可用（容器形态恒拒绝）。
- **指纹识别**：启动时采集主机指纹（MAC + uuid + hostname）用于唯一标识；实现位于 `internal/fingerprint/`。

## 端口与接口

`manage-agent` 不主动对外提供服务——它只作为客户端发起一条到 `gateway:8989` 的长连接（HTTP 控制面模式则只出站访问 `control_plane.base_url`）。

唯一本地监听是**指标面** `metrics.listen`（缺省 `127.0.0.1:19714`）：只读的 Prometheus `/metrics` 端点，暴露 agent 自身健康与主机资源指标，见 [docs/metrics.md](docs/metrics.md)。设 `metrics.enabled: false` 可完全关闭，恢复零监听。本地调试可通过 `agent/scripts/` 下的脚本观察 systemd 日志。

## 目录结构

```
agent/
├── cmd/manage-agent/            # 进程入口（main.go）
├── etc/config.yaml.example   # 配置示例（DefaultConfig 缺省值对照，支持 ${VAR} 占位符）
├── Dockerfile                # 镜像构建（用于 deploy/docker-compose 侧车模式，可选）
├── internal/
│   ├── agentlog/             # 日志门面
│   ├── action/               # 运维动作执行：upgrade/restart/config/artifact
│   ├── bpfevent/            # BPF 事件契约 bpf-event/v1：校验 + 统一构造器（跑共享黄金向量）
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
│   ├── fetch-plugins.sh      # 拉取/定位独立插件仓（tuxbuddy/manage-plugins，PLUGINS_VERSION 钉版本）
│   └── uninstall.sh          # 一键卸载
└── docs/
    ├── agent-v3.md           # 架构与运行时模型
    ├── config-apply.md       # 配置下发与生效回执口径（APPLIED / PENDING_RESTART / REJECTED）
    └── deployment.md         # 部署与运维手册
```

## 配置要点

- `etc/config.yaml.example` 示例涵盖：`heartbeat_interval_sec`、`data_dir`、`plugins_conf_dir`、`cgroup.*`、`log.*`、`control_plane.*`、`metrics.*`、`self_update.*` 等。
- 配置加载走 `github.com/oekit/core/config`：`DefaultConfig()` 预填缺省值、YAML 显式值覆盖，并支持 `${VAR}` / `${VAR:default}` 环境变量展开；`-config` 缺省为 `etc/config.yaml`（部署脚本/Dockerfile/systemd 显式传 `/opt/manage-agent/config.yaml`）。
- 生产环境下 **mTLS 证书必须由 asset-manager 签发**，不要使用示例证书。
- `cgroup` 相关参数（CPU / 内存上限）默认开启保守值，可按宿主机资源调高。

### 遥测与观测开关

| 配置项 | 默认 | 说明 |
| --- | --- | --- |
| `telemetry.bpf_stream.enabled` | `false` | 为启用的常驻插件（`mode: daemon` / `timeout<0`）接管 stdout，`bpf-event/v1` 事件 → data_type 42、`record=histogram` → data_type 41，走遥测管道 events 级（队列 + spool 补发，原始 `observed_at` 不丢）；`probe.status`/`*.stats` 本地记录只转本地日志/`manage_agent_bpf_stream_local_records_total` 指标，不进控制面事件表。关闭时不接管 stdout、零开销。常驻探针为持续流量，按节点角色（核心业务节点开 / 边缘节点关）显式开启。 |
| `persistence.telemetry_spool.*` | 见示例 | 遥测 events/artifacts 磁盘 spool 容量、保留期与补发限速（#8/#42/#43）。 |

## 受管节点操作系统

Agent 按**操作系统家族**适配，不针对单一发行版写死逻辑：

| 家族 | 识别方式 | 包管理器 | 软件包 / 软件源采集 |
|------|---------|---------|------------------|
| RHEL 系 | `ID` / `ID_LIKE` 含 `rhel`、`fedora`、`opencloudos`、`tencentos` 等 | `dnf` / `yum` | `rpm -qa`、`/etc/yum.repos.d/*.repo` |
| Debian 系 | `ID` / `ID_LIKE` 含 `debian`、`ubuntu` | `apt` | `dpkg-query`、`/etc/apt/sources.list`、`/etc/apt/sources.list.d/`（含 deb822 `.sources`） |

- 适用发行版：OpenCloudOS 8/9、TencentOS、CentOS 7 / CentOS Stream 9/10 等 RHEL 系；Ubuntu 24.04 / 26.04、Debian 12 / 13 等 Debian 系；架构 x86_64（amd64）/ arm64；需要 systemd。
- 采集插件在 `base_info` 中上报 `os_id` / `os_family` / `os_version_id` / `pkg_mgr`，用于区分节点发行版；`os_name` 优先取 `/etc/system-release`，没有时取 `/etc/os-release` 的 `PRETTY_NAME`。
- 下发脚本优先用 `bash` 执行，系统没有 `bash` 时回退到 `sh`（Debian 系默认 `/bin/sh` 是 dash）。
- 最后登录时间依次尝试 `lastlog`、`lastlog2`（Debian 13 / Ubuntu 26.04 已移除 `lastlog`）。
- 采集依赖的系统工具按"有则用、没有则回退"处理：BIOS / 主板信息没有 `dmidecode` 时读内核导出的 `/sys/devices/virtual/dmi/id`，网卡地址没有 `iproute2` 时走 netlink。内存插槽（`dmidecode`）、PCI 设备（`lspci`）、内核参数（`sysctl`）没有替代来源，缺失时对应指标为空；`install.sh` 会提示当前发行版的安装命令。
- cgroup 自保护同时适配 v1 和 v2：v1 按 `/proc/self/mountinfo` 查找控制器挂载点（RHEL 7 系把 `cpu`、`cpuacct` 合并挂在 `cpu,cpuacct` 下），v2 先把自身移入目标 cgroup、再按需在父级启用控制器。详见 [docs/deployment.md §3.2](./docs/deployment.md)。
- 脚本形式的插件按解释器识别：`bash`、`dash`、busybox `sh` 的脚本超时后都能被正确停止。

## 构建
### 方式一: 在控制平面所在机器构建，且无ca证书或需要重新生成ca证书
```bash
# === 控制平面所在机器 ===

# 1. 把控制平面对外地址写入 server 证书 SAN
#    首次部署或新增对外地址（如绑公网 IP / 域名）时执行；CA 默认目录 /data/manage/ca
sudo EXTRA_SAN="IP:<Gateway地址>" bash <旧系统-repo>/tms/deploy/scripts/init-ca.sh --force

# 2. 重启 tms gateway / asset-manager 让新证书生效
bash <旧系统-repo>/scripts/deploy.sh tms restart

# 3. 在 agent 项目里打包安装包（GATEWAY_ADDR 指向 tms gateway 对外端口 8989）
cd manage-agent
GATEWAY_ADDR=<Gateway地址>:8989 bash scripts/build-tar.sh
# 产物例如 ../bin/manage-agent-linux-amd64.tar.gz（arm64 构建机为 manage-agent-linux-arm64.tar.gz）
```

### 方式二: 在控制平面所在机器构建，ca证书已生成
```bash 
cd manage-agent
GATEWAY_ADDR=<Gateway地址>:8989 bash scripts/build-tar.sh
```

### 方式三: 在其他机器构建
```bash
# 1. 将ca.crt放到/data/manage/ca/ca.crt, 如果没有，可参考方式一中的方式生成并导出
mkdir -p /data/manage/ca/
cp ca.crt /data/manage/ca/

# 2. 在 agent 项目里打包安装包（GATEWAY_ADDR 指向 tms gateway 对外端口 8989）
cd manage-agent
GATEWAY_ADDR=<Gateway地址>:8989 bash scripts/build-tar.sh
# 产物例如 ../bin/manage-agent-linux-amd64.tar.gz（arm64 构建机为 manage-agent-linux-arm64.tar.gz）

```

### 方式四: 静态链接包（受管节点含 Debian 系或老版本系统时推荐）
方式一到方式三的产物会动态链接构建机的 glibc，无法运行在 glibc 更老的系统上（例如在 OpenCloudOS 9 上构建的包不能用于 CentOS 7）。`STATIC=1` 产出静态链接的 Agent 与插件，同一个包可运行在 x86_64 / arm64 的 glibc 与 musl 系统上，适合作混合发行版环境的统一交付包：

```bash
# 1. 准备 CA 证书（同“方式三”）
mkdir -p /data/manage/ca && cp ca.crt /data/manage/ca/

# 2. 在 golang:<Go 版本>-alpine 容器内构建（musl 工具链下产物最干净）。
#    产物固定输出到仓库的同级 bin/ 目录，因此把仓库的上级目录挂进容器。
docker run --rm -v "$(dirname "$PWD")":/work -w "/work/$(basename "$PWD")" \
  -v /data/manage/ca:/data/manage/ca:ro \
  -e GATEWAY_ADDR=<Gateway地址>:8989 -e STATIC=1 golang:1.25-alpine \
  sh -c 'apk add --no-cache bash make gcc musl-dev && bash scripts/build-tar.sh'
# 产物 ../bin/manage-agent-linux-<架构>.tar.gz，<架构> 跟随构建机 CPU（amd64 / arm64）
```

## 运行部署

```bash
# 目标机安装（需 root）
tar -xzf manage-agent-linux-amd64.tar.gz
sudo bash ./install.sh

# 查看服务状态
systemctl status manage-agent
journalctl -u manage-agent -f

# 排查采集：只采集并打印、不上报，用于确认该节点实际能采到什么
# （base_info 全量输出，其余指标组输出样例）
SYSINFO_COLLECTOR_DUMP=1 /opt/manage-agent/plugins/sysinfo_collector/sysinfo_collector
```

## 延伸阅读

- [docs/agent-v3.md](./docs/agent-v3.md) — Agent v3 架构与运行时详解
- [docs/deployment.md](./docs/deployment.md) — 离线安装、升级与运维手册
- [docs/agent-v3.md](./docs/agent-v3.md#帧协议) — 帧协议与接入语义
- [manage-plugins/sample/README.md](https://github.com/tuxbuddy/manage-plugins/blob/main/sample/README.md) - 插件开发指引（独立插件仓）
- [manage-plugins/kernel-monitor/README.md](https://github.com/tuxbuddy/manage-plugins/blob/main/kernel-monitor/README.md) - kernel-monitor 采集开关表（#82 容器归属 / #85 网络设备深度补面）

## HTTP 控制面模式新增能力（2026-12-06）

`control_plane.enabled: true` 时，除注册/心跳/仓库配置/命令执行外，新增：

```yaml
control_plane:
  enable_ops: true              # 轮询并执行 upgrade/config_push/config_fetch/restart/run_artifact/package_install
  ops_poll_interval_sec: 10
  ops_apply_root: "/"           # 配置下发/回取根目录
  allow_upgrade: false          # 替换二进制并退出，由 systemd 拉起
  allow_restart: false          # 退出进程，由 supervisor 拉起
  allow_package_install: false  # dnf/apt 安装/卸载
  enable_metrics: true          # 每 60s 上报 CPU/内存/磁盘/网络指标
  metrics_interval_sec: 60
  metrics_host_root: ""         # 容器内采集宿主机口径：宿主根只读挂载（/:/host:ro）后配 /host
  enable_inventory: true        # 启动时与每 6h 上报软件包/系统参数清单
  inventory_interval_sec: 21600
  artifact_dir: ""              # 缺省 <data_dir>/artifacts
  allow_plugin_management: false # 允许控制面 plugin_action 启停/安装插件
  plugin_socket: "/opt/manage-agent/var/chan.sock" # 插件 SDK 数据入口
```

插件数据：HTTP 模式会在 `plugin_socket` 启动 Unix socket，接收 `sysinfo_collector` / `os_monitor`
等插件的原始 `PluginData`，并通过 `POST /api/v1/agents/:id/plugin-data` 上报；服务端保留
字符串型系统信息（硬件/内核模块/sysctl/用户等），数值型同时进入指标库。

安全边界：
- 运维动作默认关闭，逐项显式开启；
- `config_push` 只接受绝对路径且拒绝 `..`，刷新命令有 allowlist；
- `package_install` 校验包名字符并只调用 apt-get/dnf/yum；
- `run_artifact` 支持 sha256 校验、进程组超时与输出截断。

## 许可证

本项目采用 **GNU General Public License v2.0 only**（SPDX: `GPL-2.0-only`，见 [`LICENSE`](./LICENSE)）。派生自 OpenCloudOS OCManager / ocm-agent（GPL-2.0）的归属声明与第三方依赖说明见 [`NOTICE`](./NOTICE)。
