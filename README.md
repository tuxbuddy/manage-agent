> 受管节点 agent，与 `manage-service`（控制面）、`manage-frontend`（管理台）组成三件套。

# manage-agent — 主机采集与执行 Agent

`manage-agent` 是部署在每一台受管主机上的**唯一进程**，既是数据采集器也是任务执行器。它通过 HTTP(S) 直连 `manage-service` 控制面，负责把本机指标 / 资产 / 事件 / 插件数据推送给后台，同时接受升级、配置下发、物料拉取、重启等运维指令并回报结果。

> **产品定位**：**通用 Linux 系统观测 Agent**（TuxBuddy Manage 产品线节点面）——常驻系统采集（含 eBPF Sensor 内核观测）+ 受控系统运维。组织定位见 [TuxBuddy#8](https://github.com/TuxBuddy/TuxBuddy/issues/8)。

## 仓库结构与运行时标识

- **模块划分**：主模块 `github.com/tuxbuddy/manage-agent`；插件（SDK / protocol / bpfevent / policy / 内置插件）已拆到独立仓库 [tuxbuddy/manage-plugins](https://github.com/tuxbuddy/manage-plugins)，宿主通过 Go modules 依赖其共享库（钉发布版本），插件二进制与清单按 `PLUGINS_VERSION`（缺省 `v0.2.0`）从该仓构建。
- **协议与契约**：控制面通信走 HTTP(S) JSON API（`/api/v1/agents/...`）；插件数据经 Unix socket（`<data_dir>/../var/chan.sock`）上交；插件侧 protobuf 契约（`.proto` 与生成代码）在插件仓 `manage-plugins/protocol`，宿主与插件经模块版本共享同一份契约。
- **运行时标识**：二进制名 `manage-agent`、安装目录 `/opt/manage-agent`、systemd 单元 `manage-agent.service`、数据目录 `/opt/manage-agent/data`。
- **存量节点升级**：从旧版安装就地迁移用 `scripts/migrate-to-manage-agent.sh`——它会停用旧单元、搬迁安装目录并改写配置路径，agent 身份与证书保持不变，控制面上仍是同一个节点。deploy 仓的批量升级脚本只支持 `/opt/manage-agent` 新布局（旧布局兼容分支已移除）。
- **多发行版适配**：Debian/RHEL 两系采集、cgroup v1/v2、dash/busybox 脚本插件、静态构建，明细见 `docs/deployment.md`。

## 控制面通信（manage-service，唯一模式）

`control_plane.enabled` 必须为 `true`——旧 gateway / TCP 帧协议模式已随服务端兼容面下线移除（manage-agent#124），agent 全部能力走 HTTP 直连 `manage-service`：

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
data_dir: /opt/manage-agent/data
control_plane:
  enabled: true
  base_url: https://manage.example.com:18081
  register_token: "mrt_xxx"          # 控制台签发的是一次性令牌；共享模式下填 AGENT_REGISTER_TOKEN
  ca_file: /opt/manage-agent/data/ca.crt  # 校验控制面 TLS；留空时自动探测 <data_dir>/ca.crt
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

- **上游**：仅连接控制面 `control_plane.base_url`；**不直连** 任何其他后台服务。
- **下游**：操作系统本体（进程、文件、cgroup、网络）。
- **协议**：HTTP(S) JSON API（`/api/v1/agents/...`），per-agent 令牌与 mTLS 鉴权；插件数据经 Unix socket 上交。
- **不承担**：任何服务端逻辑；Agent 只是"听话的执行器 + 诚实的采集器"。

## 拓扑

```
   ┌──────────────── 受管主机 ────────────────┐
   │                                          │
   │   本机 OS ──采集──▶ [ manage-agent ] ◀──指令── │
   │                        │  ▲              │
   └────────────────────────┼──┼──────────────┘
                            │  │
                            ▼  │  HTTP(S) + mTLS / per-agent 令牌
                   ┌────────┴────────┐
                   │ manage-service  │
                   └─────────────────┘
```

## 关键特性

- **HTTP 控制面轮询**：注册 / 心跳 / 仓库配置 / 命令 / 运维 / 指标 / 清单 / 插件数据都经 HTTP 直连控制面；请求失败自动退避重试，并记录离线窗口观测。
- **身份与 mTLS**：首次启动向 `manage-service` 注册，用一次性/共享注册令牌换取 per-agent 令牌与客户端证书（CN=agent_id）；后续请求携带 `X-Agent-Token` 与 mTLS，身份持久化在 `<data_dir>`（`http-agent-state.json`、`client.crt|client.key`），重启不重复注册。
- **自保护**：使用 Linux cgroup 限制自身的 CPU / 内存占用，避免"运维代理反而成为事故源头"。
- **受控运维**：控制面下发 ops task（`upgrade` / `config_push` / `config_fetch` / `restart` / `run_artifact` / `package_install`），逐项开关默认关闭；节点本地策略可在执行前先行裁决。
- **自助升级**：独立通道 —— agent 自己拉版本清单（sha256 必填 + ed25519 验签 + ELF 形态校验），自主替换二进制，失败自动回滚并熔断；不依赖控制面任务，也不依赖 SSH，仅 systemd 直装形态可用（容器形态恒拒绝）。
- **指纹识别**：启动/注册时采集主机身份（machine-id / hostname / MAC / IP / 发行版）用于唯一标识；实现位于 `internal/httpreport/collect.go`。
- **插件体系**：插件管理器经 Unix socket 接收采集数据，支持清单上报与控制面 `plugin_action` 启停/安装插件。

## 端口与接口

`manage-agent` 不主动对外提供服务——它只作为客户端出站访问 `control_plane.base_url`（HTTP(S)）。

唯一本地监听是**指标面** `metrics.listen`（缺省 `127.0.0.1:19714`）：只读的 Prometheus `/metrics` 端点，暴露 agent 自身健康与主机资源指标，见 [docs/metrics.md](docs/metrics.md)。设 `metrics.enabled: false` 可完全关闭，恢复零监听。本地调试可通过 `journalctl -u manage-agent -f` 观察 systemd 日志。

## 目录结构

```
manage-agent/
├── cmd/
│   ├── manage-agent/            # 进程入口（main.go）与启动对账/热配置
│   └── agent-releasesign/       # 发布清单签名工具
├── etc/config.yaml.example      # 配置示例（DefaultConfig 缺省值对照，支持 ${VAR} 占位符）
├── Dockerfile                   # 镜像构建（用于 deploy/k8s DaemonSet 等形态，可选）
├── internal/
│   ├── agentlog/                # 日志门面
│   ├── cgroup/                  # 自身资源限制
│   ├── config/                  # 配置解析与热更新
│   ├── datachan/                # 创建 unix socket，接收插件数据
│   ├── edge/                    # 离线探测与离线自治
│   ├── heartbeat/               # 心跳周期
│   ├── httpreport/              # HTTP 控制面：注册/心跳/命令/运维/指标/清单/终端/K8s...
│   ├── k8sreport/               # K8s 元数据采集上报
│   ├── metrics/                 # 本地 Prometheus 指标面
│   ├── outbox/                  # 命令/运维结果本地持久化与补发
│   ├── plugin/                  # 插件管理，负责拉起插件
│   ├── protect/                 # 写保护窗口（cgroup 封装 + 崩溃恢复）
│   ├── reconcile/               # 声明式配置对账（历史 TCP 模式组件）
│   ├── selfupdate/              # 独立自助升级通道
│   ├── sensorline/              # 内核观测（eBPF Sensor）调度
│   ├── taskrunner/              # 任务调度与并发控制
│   ├── upgrade/                 # 升级执行、回滚与验签
│   └── version/                 # 版本信息
├── scripts/
│   ├── build-tar.sh             # 打包离线安装包
│   ├── install.sh               # 一键安装
│   ├── manage-agent.service     # systemd unit
│   ├── fetch-plugins.sh         # 拉取/定位独立插件仓（tuxbuddy/manage-plugins，PLUGINS_VERSION 钉版本）
│   ├── migrate-to-manage-agent.sh # 存量节点迁移
│   └── uninstall.sh             # 一键卸载
└── docs/
    ├── agent-v3.md              # 架构与运行时模型
    ├── config-apply.md          # 配置下发与生效回执口径（历史设计记录）
    ├── deployment.md            # 部署与运维手册
    └── ...
```

## 配置要点

- `etc/config.yaml.example` 示例涵盖：`heartbeat_interval_sec`、`data_dir`、`plugins_conf_dir`、`cgroup.*`、`log.*`、`control_plane.*`、`metrics.*`、`self_update.*` 等。
- 配置加载走 `github.com/oekit/core/config`：`DefaultConfig()` 预填缺省值、YAML 显式值覆盖，并支持 `${VAR}` / `${VAR:default}` 环境变量展开；`-config` 缺省为 `etc/config.yaml`（部署脚本/Dockerfile/systemd 显式传 `/opt/manage-agent/config.yaml`）。
- 生产环境下 **控制面 TLS 证书由 manage-service 部署统一签发**，不要使用示例证书；`control_plane.ca_file` 指向控制面 CA，留空时自动探测 `<data_dir>/ca.crt`。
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

打包脚本 `scripts/build-tar.sh` 通过环境变量把部署参数写入包内 `config.yaml`：

| 变量 | 作用 |
| --- | --- |
| `CONTROL_PLANE_URL` | 写入 `control_plane.base_url`（如 `https://manage.example.com:18081`） |
| `CONTROL_PLANE_REGISTER_TOKEN` | 写入 `control_plane.register_token`（一次性令牌或共享注册令牌） |
| `CA_CERT` | 控制面 CA 证书路径，随包携带为 `ca.crt`（安装时落到 `/opt/manage-agent/data/ca.crt`） |
| `STATIC` | `1` 时产出静态链接的二进制与插件，跨 glibc/musl 发行版通用 |

### 方式一：在控制面所在机器构建（携带 CA 与控制面地址）
```bash
cd manage-agent
CONTROL_PLANE_URL=https://manage.example.com:18081 \
CONTROL_PLANE_REGISTER_TOKEN=mrt_xxx \
CA_CERT=/path/to/control-plane-ca.crt \
bash scripts/build-tar.sh
# 产物例如 ../bin/manage-agent-linux-amd64.tar.gz（arm64 构建机为 manage-agent-linux-arm64.tar.gz）
```

### 方式二：已有控制面地址与 CA，直接打包
```bash
cd manage-agent
CONTROL_PLANE_URL=https://manage.example.com:18081 \
CA_CERT=./ca.crt \
bash scripts/build-tar.sh
```

### 方式三：在其他机器构建
```bash
# 先把控制面 CA 拷到构建目录（文件名任意，用 CA_CERT 指定）
cp /path/to/ca.crt ./ca.crt

cd manage-agent
CONTROL_PLANE_URL=https://manage.example.com:18081 \
CA_CERT=./ca.crt \
bash scripts/build-tar.sh
```

### 方式四: 静态链接包（受管节点含 Debian 系或老版本系统时推荐）
方式一到方式三的产物会动态链接构建机的 glibc，无法运行在 glibc 更老的系统上（例如在 OpenCloudOS 9 上构建的包不能用于 CentOS 7）。`STATIC=1` 产出静态链接的 Agent 与插件，同一个包可运行在 x86_64 / arm64 的 glibc 与 musl 系统上，适合作混合发行版环境的统一交付包：

```bash
# 1. 准备控制面 CA（同“方式三”）
cp /path/to/ca.crt ./ca.crt

# 2. 在 golang:<Go 版本>-alpine 容器内构建（musl 工具链下产物最干净）。
#    产物固定输出到仓库的同级 bin/ 目录，因此把仓库的上级目录挂进容器。
cd manage-agent
docker run --rm -v "$(dirname "$PWD")":/work -w "/work/$(basename "$PWD")" \
  -v "$PWD/ca.crt:/work/$(basename "$PWD")/ca.crt:ro" \
  -e CONTROL_PLANE_URL=https://manage.example.com:18081 \
  -e CONTROL_PLANE_REGISTER_TOKEN=mrt_xxx \
  -e CA_CERT=./ca.crt -e STATIC=1 golang:1.27-alpine \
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
- [docs/config-apply.md](./docs/config-apply.md) — 配置下发与生效回执口径（历史设计记录）
- [manage-plugins/sample/README.md](https://github.com/tuxbuddy/manage-plugins/blob/main/sample/README.md) - 插件开发指引（独立插件仓）
- [manage-plugins/kernel-monitor/README.md](https://github.com/tuxbuddy/manage-plugins/blob/main/kernel-monitor/README.md) - kernel-monitor 采集开关表（#82 容器归属 / #85 网络设备深度补面）

## 运维与观测能力

`control_plane.enabled: true` 时，除注册/心跳/仓库配置/命令执行/远程终端外，还支持：

```yaml
control_plane:
  enable_ops: true              # 轮询并执行 upgrade/config_push/config_fetch/restart/run_artifact/package_install
  ops_poll_interval_sec: 10
  ops_apply_root: "/"           # 配置下发/回取根目录
  allow_upgrade: false          # 替换二进制并退出，由 systemd 拉起
  allow_restart: false          # 退出进程，由 supervisor 拉起
  allow_package_install: false  # dnf/apt 安装/卸载
  allow_patch_apply: false  # 仅原生 Linux Agent，须同时开启 enable_inventory
  allow_reboot: false       # 单独授权，重启后校验 boot_id
  allow_file_distribute: false
  distribution_roots: []    # 仅允许已存在的专用目录，例如 ["/srv/delivery"]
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

### 控制台作业、文件分发和补丁

升级二进制不会更改节点策略。`enable_ops` 控制任务轮询。开启 `enable_inventory` 后，节点在清单里发送 `workflow_capabilities`，每次领取任务还会报告当时可用的动作。关闭某个开关后重启 Agent，新清单会撤销相应能力。节点仍会检查本地路径、命令和超时策略。拒绝执行时上报 `denied` 及原因。

| 能力 | 节点要求 | 执行与核验 |
|---|---|---|
| `patch.assess` | 原生 Linux，能识别 apt、dnf 或 yum | 只上传包清单。Manage 负责比较版本 |
| `patch.apply` | 另开 `allow_patch_apply`，有相应系统权限 | 先核对已安装版本，固定目标版本安装。回传安装前后版本、退出码，并唤醒清单采集。RPM 包需要完整 release |
| `reboot` | 原生 Linux、可读启动标识，另开 `allow_reboot` | 只响应单独审批的重启任务。延迟至少一分钟，重启后的新清单和心跳供 Manage 复核 |
| `file.distribute` | 另开 `allow_file_distribute`，配置至少一个 `distribution_roots` 目录 | 只收受管物料和绝对路径，核对 SHA-256 后在同一目录原子替换。仅支持 `0600` 和 `0644` |

文件分发目录应专用、预先创建，避免其他账号写入。按需给节点授权并等待新清单，默认关闭所有新增写操作。脚本沿用 `run_artifact`，该能力随运维轮询已有的执行策略生效。保留任务编号、版本和回执，用于检查执行时的配置及策略。包安装失败后先核对新清单，避免重复安装。

仓内 `go test ./internal/httpreport` 覆盖开关、回执、路径和版本约束。Linux 原生测试用独立测试目录里的模拟包管理器及本地 HTTP 物料服务，测试期间无需在宿主机安装软件或重启。

## 许可证

本项目采用 **GNU General Public License v2.0 only**（SPDX: `GPL-2.0-only`，见 [`LICENSE`](./LICENSE)）。派生自 OpenCloudOS OCManager / ocm-agent（GPL-2.0）的归属声明与第三方依赖说明见 [`NOTICE`](./NOTICE)。
