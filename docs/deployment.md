# manage-agent 部署手册

本手册面向首次部署 manage-agent 的运维/研发人员，从"一台干净机器"
出发一步步带到"服务稳定运行 + 会看日志 + 能处理故障"。整个过程
大致 5 分钟。设计背景与模块代码结构见 [agent-v3.md](./agent-v3.md)
与 `docs/TMS开源方案.md`。

## 1. 环境要求

manage-agent 是 Go 编译出的单二进制，跨 Linux 发行版通用；下列是
**验证过**的最低要求：

| 维度 | 要求 | 说明 |
|---|---|---|
| 架构 | linux/amd64、linux/arm64 | 部署包按构建机架构命名；交叉编译需要匹配的 C 工具链（agent 依赖 cgo） |
| 内核 | Linux ≥ 3.10 | 若要启用 cgroup v2，需 ≥ 4.15 |
| 发行版 | RHEL 系：OpenCloudOS、TencentOS、CentOS 7 / CentOS Stream 9/10；Debian 系：Ubuntu 24.04 / 26.04、Debian 12 / 13 | 使用 systemd 作为 supervisor；更早的 Debian 9 / Ubuntu 18.04 同理，未逐一验证 |
| 磁盘 | ≥ 500 MB | 二进制 + 日志 + `ongoing.db` + `tasks/work/` 解压临时区 |
| 内存 | ≥ 128 MB 空闲 | cgroup 默认配额 256 MB，可调 |
| 出站网络 | 能直连 Gateway `host:8989` | 可白名单，Gateway 侧见总部署文档 |
| 权限 | root 或具备 `/opt/manage-agent/` 写入权限的账号 | systemd 默认以 root 拉起 |
| 系统依赖 | `sh`, `chattr`（e2fsprogs 提供） | `run_artifact` 任务需要 shell（有 `bash` 时优先用 `bash`，否则用 `sh`）；`protect` 需要 `chattr` |
| 可选依赖 | `bash`, `dmidecode`, `lspci`（pciutils）, `sysctl`（procps） | 只影响采集项：缺 `dmidecode` 时拿不到内存插槽和 BIOS / 主板详情，缺 `lspci` 时没有 PCI 设备，缺 `sysctl` 时没有内核参数；`install.sh` 发现缺失时会给出当前发行版的安装命令 |

**端口**：manage-agent **不监听任何端口**，所有通信走主动出站的 TCP 长连接，
因此无需在本机开入站防火墙。

**关于二进制与 libc**：agent 依赖 cgo（SQLite），默认构建产物会动态链接构建机的
libc，只能运行在 glibc 不低于构建机的系统上。受管节点包含 Debian 系或较老的系统时，
请按 [README「方式四：静态链接包」](../README.md#方式四-静态链接包受管节点含-debian-系或老版本系统时推荐)
构建静态链接包，同一个包可在各发行版上运行。

## 2. 快速部署（5 分钟跑通）

部署包由 `manage-agent/scripts/build-tar.sh` 产出，产物是
`bin/manage-agent-linux-<架构>.tar.gz`（`amd64` / `arm64`，跟随构建机 CPU），
内含二进制 + config.yaml + install.sh + uninstall.sh + systemd unit
（+ 如果构建机有 CA，会带上 `ca.crt`）。

### 2.1 构建部署包（一次性）

在仓库根目录执行：

```bash
./manage-agent/scripts/build-tar.sh
# => bin/manage-agent-linux-amd64.tar.gz
```

默认构建依赖构建机的 libc（见 §1「关于二进制与 libc」）。加上 `STATIC=1`
（建议在 `golang:<版本>-alpine` 容器里构建）产出静态链接包，
可跨 glibc 版本、跨发行版分发，详见 README「方式四」。
`install.sh` 会把二进制和配置拷到 `/opt/manage-agent/`；如果系统缺少只影响采集项的
可选工具（`dmidecode` / `lspci` / `sysctl`），会打印当前发行版对应的安装命令，不影响安装。

### 2.2 目标机安装

把 tar 包拷到目标机任意目录后解压并运行 `install.sh`：

```bash
tar xzf manage-agent-linux-amd64.tar.gz -C /tmp/manage-agent-install
cd /tmp/manage-agent-install

# 1) 按实际环境改 config.yaml（至少确认 control_plane.enabled/base_url 等）
vi config.yaml

# 2) 如构建包未带 ca.crt，手动放到同目录（install.sh 会拷到 data/）
cp /path/to/your/ca.crt .    # 按需

sudo ./install.sh
# => 自动拷贝到 /opt/manage-agent/，安装 systemd unit，enable + start
```

`install.sh` 做三件事：
1. 把 `manage-agent / config.yaml` 拷到 `/opt/manage-agent/`；
2. `ca.crt` 拷到 `/opt/manage-agent/data/`（如果存在）；
3. 安装 systemd unit 并立即 `systemctl start`。

### 2.3 验证

```bash
systemctl status manage-agent           # active (running)
journalctl -u manage-agent -n 50 --no-pager  # 看前 50 行日志
```

健康标志：看到 `agent running` 这条日志 + `agent_id` 非零。

## 3. 配置字典

配置文件默认路径为 `etc/config.yaml`（相对工作目录），由启动参数
`-config` 覆盖；systemd unit 与 Docker 镜像显式传 `-config /opt/manage-agent/config.yaml`。
加载走 `github.com/oekit/core/config`：`DefaultConfig()` 预填缺省值、YAML 显式值覆盖，
支持 `${VAR}` / `${VAR:default}` 环境变量展开。下表按 YAML 层级展开，**字面**与
`etc/config.yaml.example` 对齐，语义以 `internal/config/config.go` 的 `Config` 结构为准。

### 3.1 顶层

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `gateway_addrs` | `[]string` | `["127.0.0.1:8989"]` | Gateway 地址列表；按序尝试直到建连成功 |
| `heartbeat_interval_sec` | `int` | `60` | HEARTBEAT 间隔秒数；小于 Gateway 侧 `offline_threshold` 的一半 |
| `data_dir` | `string` | `/opt/manage-agent/data` | 运行时数据目录（证书、`ongoing.db`） |

### 3.2 `cgroup`

默认关闭；生产建议开启，防止 agent 自身消耗过多资源。

| 字段 | 默认 | 说明 |
|---|---|---|
| `enabled` | `false` | 置 true 才会应用下面三项 |
| `cpu_percent` | `50` | 目标 CPU 百分比（单核） |
| `memory_mb` | `256` | 内存硬上限 MB |
| `cgroup_path` | `/sys/fs/cgroup/manage-agent` | cgroup v1/v2 自适应，见下 |

两种 cgroup 版本下 `cgroup_path` 的用法：

- **cgroup v2**（CentOS Stream 9/10、Ubuntu 22.04+、Debian 12+、OpenCloudOS 9 的默认设置）：
  按路径原样创建 cgroup。agent 会先把自身移入该 cgroup，再检查父级是否已启用
  `cpu` / `memory` 控制器，未启用时尽力在父级启用；父级仍有其他进程时内核不允许启用，
  此时 `cpu.max` / `memory.max` 写入失败并打印 `cgroup apply failed`，agent 继续运行。
  把 `cgroup_path` 放在 cgroup 根目录下（默认值）最稳妥。
- **cgroup v1**（CentOS 7、RHEL 8 / OpenCloudOS 8 等的默认设置）：
  取 `cgroup_path` 的最后一级目录名，分别建在各控制器的挂载点下。控制器可以合并挂载、
  目录名不一定是控制器名（例如 CentOS 7 的 `cpu,cpuacct`），agent 按 `/proc/self/mountinfo`
  查找实际挂载点，无需手工区分。

### 3.3 `log`

| 字段 | 默认 | 说明 |
|---|---|---|
| `level` | `info` | `debug / info / warn / error` |
| `output` | `stdout` | `stdout` 由 journald 托管；或绝对路径如 `/var/log/manage-agent.log`（需 logrotate） |

### 3.4 `large_data`（全部可选）

不配置任何字段即使用默认值（见 `data.DefaultLargeReporterConfig()`）。
仅在需要精细调参时覆盖：

| 字段 | 单位 | 说明 |
|---|---|---|
| `max_data_size_mb` | MB | 单次 `Report()` 最大载荷，默认 20 |
| `per_fragment_timeout_ms` | ms | 单分片 ACK 等待 |
| `per_fragment_retries` | 次 | 单分片重试次数 |
| `session_timeout_sec` | 秒 | 会话整体超时 |
| `req_new_wait_timeout_ms` | ms | REQ_NEW 等待 ACK 超时 |
| `restart_retries` | 次 | Resume 时整会话级重试上限 |
| `resume_skip_on_missing` | bool | Resume 时找不到原载荷源是否跳过 |
| `ongoing_db_path` | path | 覆盖默认 `<data_dir>/ongoing.db` |

### 3.5 `collector`（演示采集器）

生产务必保持关闭。仅用于端到端联调：

| 字段 | 默认 | 说明 |
|---|---|---|
| `enabled` | `false` | true 时按 `interval_sec` 发占位小包 |
| `interval_sec` | `30` | 间隔 |
| `payload_bytes` | `0` | 单包字节数（0 使用 `DefaultCollectorConfig`） |

### 3.6 `fingerprint`（首次注册网卡偏好）

仅在首次注册分支生效；已有 `client.crt` 的已注册 agent 无影响。

| 字段 | 默认 | 说明 |
|---|---|---|
| `prefer_iface` | `""` | 留空则按 "RFC1918/CGNAT 内网 → 任意 UP 网卡" 瀑布选卡；填写网卡名（如 `eth1`）可强制选中该网卡 |

注意：agent 会从选中的网卡同时抽取一个合法 IPv6（ULA 优先 / GUA 兜底）
写入启动日志；本版本 v6 仅做观测，不经 REGISTER 帧上报。

## 4. 进程管理

manage-agent 必须在 supervisor 下运行，因为 upgrade 动作以 "替换二进制 + 进程
自退出 + supervisor 重拉" 的方式实现。仓库提供的 systemd unit：

```ini
# /etc/systemd/system/manage-agent.service （来自 scripts/manage-agent.service）
[Unit]
Description=旧系统 Agent
After=network.target

[Service]
Type=simple
ExecStart=/opt/manage-agent/manage-agent -config /opt/manage-agent/config.yaml
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

常用命令：

```bash
systemctl status   manage-agent          # 查看状态
systemctl restart  manage-agent          # 改配置后重启
systemctl stop     manage-agent          # 停止（uninstall 之外很少用）
systemctl disable  manage-agent          # 取消开机自启
journalctl -u manage-agent -f            # 跟随日志（log.output=stdout 时）
journalctl -u manage-agent --since "10min ago"
```

## 5. 日志与诊断

- `log.output: stdout`（默认）：日志由 journald 接管，按上面命令查；
- `log.output: /var/log/manage-agent.log`：自行用 logrotate 轮转，仓库
  未强制提供样例（避免与发行版冲突）。

关键日志字段（可 grep 定位）：

| 字段 | 示例 | 用途 |
|---|---|---|
| `agent_id` | `12345` | 锁定某台 agent 的全部上下文 |
| `task_id` | `ops-2025-0001` | 单个任务全生命周期 |
| `kind` | `upgrade / run_artifact` | 定位到具体执行器 |
| `error_code` | `E_DOWNLOAD` | 在 `taskrunner/errors.go` 可查全量枚举 |

典型健康日志序列：`starting manage-agent` → `cgroup limits applied`
→ `agent running agent_id=…` → 周期性 `heartbeat sent`。

## 6. 常见故障

### 6.1 连不上 Gateway

**现象**：日志反复打印 `reconnect attempt` 且 err 含 `connect: connection refused`。
**处理**：
1. 用 `nc -vz <gateway_addr> 8989` 确认网络连通；
2. 若连通，查 Gateway 侧是否监听正确端口；
3. 白名单/安全组是否放行出站。

### 6.2 mTLS 握手失败

**现象**：日志 `tls: bad certificate` / `x509: certificate signed by unknown authority`。
**处理**：
1. 确认 `data_dir/ca.crt` 是本集群 CA 的 PEM 证书；
2. 已注册 agent：`data_dir/client.crt` 被误删后必须先
   `systemctl stop manage-agent && rm -rf /opt/manage-agent/data/client.*`
   让它走首次注册重新签发；
3. Gateway 侧确认 CA 与 agent 一致。

### 6.3 注册被拒

**现象**：日志 `registration failed: …`。
**处理**：通常是 Gateway 配置的 CSR 白名单或机器指纹黑名单；
结合 Gateway 侧 `register_*` 日志联合排查。

### 6.4 大数据上报卡住

**现象**：某业务 `Report()` 长时间无终态。
**处理**：
1. `grep task_id=<id>` 本地日志，定位会话 id；
2. `sqlite3 /opt/manage-agent/data/ongoing.db 'select * from ongoing_tasks'`
   看 state 停在哪一步；
3. 确认是否超过 `large_data.session_timeout_sec`。

### 6.5 cgroup 应用失败

**现象**：日志 `cgroup apply failed`，但 agent 仍继续运行。
**处理**：多数是 cgroup v2 环境 + `cgroup_path` 指了 v1 路径，或
无权限创建。临时关闭 `cgroup.enabled`，或改为 `/sys/fs/cgroup/system.slice/manage-agent`
（systemd 分片下）。

逐项排查：

1. 看报错里的文件名：`set cpu.max` / `set memory.max`（v2）说明父 cgroup 没有启用对应
   控制器且 agent 无法启用（父级还有别的进程），把 `cgroup_path` 改到 cgroup 根目录下；
   `create cgroup dir` 多半是没有 root 权限或路径所在文件系统只读。
2. v1 下报 `cgroup v1 controller is not mounted at ...`：说明该控制器在当前系统（或容器）
   没有挂载，需要在宿主机开启对应控制器，或关闭 `cgroup.enabled`。
3. 容器内运行时，cgroup 的可写范围取决于运行时的委派设置；官方 `Dockerfile` 的
   sidecar 方式下 agent 是 1 号进程，可以正常自限，但挂载为只读的 cgroup 文件系统除外。

### 6.6 首次注册失败：fingerprint / registration failed

**现象 A**：日志 `fingerprint detection failed` 后进程退出。
agent 无法从本机网卡返回合法的 `(IPv4, MAC)` 指纹（所有网卡要么 DOWN、
要么 MAC 非法、要么无 IPv4）。常见原因与处理：

1. 容器、netns 或 chroot 环境里只有 loopback：请在宿主机部署，或给
   容器挂入真实网卡；
2. `config.yaml` 的 `fingerprint.prefer_iface` 指向了一个不存在的网卡：
   确认拼写，或改回留空让 agent 自动选卡；
3. 网卡都是 IPoIB / bond slave 等 HardwareAddr 长度非 6 的设备：在上层
   `bond0` / IP-over-IB 视图卡上搭配 `prefer_iface`。

**现象 B**：指纹日志 `fingerprint fell back to non-private IPv4` + 随后
`registration failed`。agent 没有内网 IP，注册包执的是公网 IP；
若 asset-manager 白名单登记的是内网 IP 就会被拒绝。处理：让管理员按
`fingerprint detected` 日志里的 IP/MAC 更新白名单，或配置 `prefer_iface` 选
到内网网卡。

### 6.7 容器 / K8s 场景下 veth MAC 每次重建后变化

**现象**：Pod 滚动重建后新 Pod 的 MAC 与白名单不一致导致注册被拒。
**处理**提供两条路线：

1. **在 Pod spec 中固定 MAC/IP**（需 CNI 支持，如 Multus + macvlan），
   再用 `fingerprint.prefer_iface` 锁定到这张要求稳定地址的网卡；
2. **在 asset-manager 侧仅以 `uuid` 单键匹配**，放弃 MAC/IP 卡点。这需
   改 asset-manager 配置，属部署侧策略决策。

agent 层不提供"try fallback by uuid"的自动减级，防止隐藏白名单配置漏洞。

## 7. 升级

### 7.1 在线升级（推荐）

任务平台下发 `kind=upgrade` 的 TASK_PUSH：agent 自行下载新二进制
（走 Artifact 帧协议，见 `docs/pull-based-artifact-protocol.md`），
MD5 校验通过后 `rename()` 替换 `/opt/manage-agent/manage-agent` 并 `exit(0)`，
systemd 立即拉起新进程。整个过程不需要登录目标机。

上报终态在 task 平台的 `task_targets.result` 中可查，字段见
`upgrade.Report`。

### 7.2 离线升级

当需要绕开 Gateway（如平台故障、版本不兼容）时，等同于"重装"：

```bash
# 目标机
sudo systemctl stop manage-agent

# 本地重新构建部署包后上传新的 tar.gz
tar xzf manage-agent-linux-amd64.tar.gz -C /tmp/manage-agent-upgrade
sudo cp /tmp/manage-agent-upgrade/manage-agent /opt/manage-agent/
# config.yaml 一般不动；若新版本新增字段，参考 §3 手动合并

sudo systemctl start manage-agent
```

**注意**：`/opt/manage-agent/data/` 保留，`client.crt`、`ongoing.db` 不可丢失，
否则 agent_id 会作废重新注册。

## 8. 独立自助升级通道（self-update）

除控制面下发任务（§7.1）与 SSH 脚本（`manage` 仓 `scripts/upgrade-agent-fleet.sh`）外，
agent 还有一条**完全独立**的升级通道：它自己拉版本清单、自己校验、自己替换二进制，
**不依赖控制面任务，也不依赖 SSH**。

### 8.1 适用范围

| 形态 | 自更新 | 说明 |
|---|---|---|
| systemd 直装的裸机 / VM | 支持 | 本节描述的形态 |
| 容器（k8s DaemonSet / docker） | 恒拒绝 | 二进制来自镜像，替换容器可写层会在 Pod 重建后丢失 |

容器形态下 agent 会记一条 `deferred` 事件并跳过升级，集群内节点的升级走镜像滚动
（`manage` 仓 `scripts/rollout-agent-fleet.sh` 与 `kubectl rollout`）。

### 8.2 开启方式

```yaml
self_update:
  enabled: true
  manifest_url: "https://dl.example.com/tuxbuddy/manifest.json"
  channel: "stable"
  keys_file: "/opt/manage-agent/data/release-keys.pem"
  ca_file: "/opt/manage-agent/data/ca.crt"
```

公钥文件（`release-keys.pem`）是**受信任的签名公钥集合**：PEM 格式，每个公钥一个
`PUBLIC KEY` block，`key_id` 取公钥 SPKI(DER) 的 SHA-256 前 16 位。轮换时把新公钥
追加进文件即可（文件按 mtime 热加载，无需重启）；吊销则把 `key_id` 写进
`release-keys.revoked`（每行一个）。

### 8.3 升级流程与三重校验

```
拉清单 -> 选版本 -> 下载（断点续传） -> 三重校验 -> 备份旧二进制 -> 原子替换 -> 退出 -> systemd 拉起
```

三重校验（任一不过即拒绝升级、当前版本纹丝不动）：

1. **sha256 必填校验** —— 期望值为空一律拒绝（不复刻旧通道「空值即放行」的行为）；
2. **ed25519 签名** —— 按**条目**签名，key_id 未知或已吊销即拒绝；
3. **制品形态** —— ELF 魔数 + 64 位 + 架构匹配 + 大小匹配。

清单 schema 为 `agent-release-manifest/v1`，条目形如：

```json
{
  "version": "0.3.0",
  "os": "linux",
  "arch": "arm64",
  "url": "https://dl.example.com/tuxbuddy/manage-agent/0.3.0/manage-agent-linux-arm64",
  "sha256": "6eb16d470787e4428b766e5b17478408e824b2793dcf9945a2f5d202f69eaff6",
  "size": 13208688,
  "signature": "<base64 ed25519 分离签名>",
  "key_id": "3f2a91c0b7d45e68"
}
```

### 8.4 回滚与熔断

- 替换前把旧二进制备份为 `/opt/manage-agent/manage-agent.prev`；
- 新进程启动时做自检（版本对得上、配置能重新解析、数据目录可写）；
- 自检失败或崩溃循环（启动次数 >= `max_boot_attempts`）→ **自动换回旧版本**并退出，
  由 systemd 拉起旧二进制；
- 回滚后该版本被写入 `blocked.json` **熔断**，不再自动重试（避免「升级 -> 崩溃 -> 回滚 ->
  又升级」的循环）；解除需运维显式删除该条目。

### 8.5 事件与排障

事件先落本地 journal（`<data_dir>/selfupdate/journal.jsonl`），断网不丢；开启 `report_to_control_plane`（缺省 true）且处于 HTTP 控制面模式时，另按偏移补报到控制面 `POST /api/v1/agents/:id/self-update-events`，重复上报由服务端按事件 id 去重：

| 事件 | 含义 |
|---|---|
| `fetched` / `manifest_failed` | 清单拉取结果 |
| `selected` / `noop` | 版本选择结果（`noop` 的 detail 是原因） |
| `downloading` / `download_failed` | 下载 |
| `verify_failed` / `signature_rejected` | 三重校验 |
| `replaced` / `succeeded` / `rolled_back` / `blocked` / `deferred` | 替换、健康确认、回滚、熔断、容器形态跳过 |

```bash
# 看最近的自更新事件
tail -n 50 /opt/manage-agent/data/selfupdate/journal.jsonl

# 看升级状态与熔断列表
cat /opt/manage-agent/data/selfupdate/pending.json      # 升级未确认时存在
cat /opt/manage-agent/data/selfupdate/blocked.json      # 熔断列表
```

### 8.6 与其它升级路径的关系

- 本通道与控制面 `upgrade` 动作（`control_plane.allow_upgrade`）**不要同时开启**：
  两者都会替换同一个二进制，而旧通道尚未接入本通道的升级锁；
- 旧通道的校验口径（MD5 / 空值放行）未在本期收口，见 issue #4；
- 本通道与 SSH 脚本的关系：先用本通道铺开，最后几台因权限拿不到的再用脚本兜。

### 8.7 本期已知边界

- `self_update.health_check_timeout_sec` 是**预留项**：健康确认当前由「启动自检 + 启动次数（`max_boot_attempts`）」判定，设置它不会有任何效果。
- 事件补报已实装（M4）：`report_to_control_plane: true` 且 `control_plane.enabled` 时，agent 按 journal 字节偏移把事件批量补报到 `<base_url>/api/v1/agents/:id/self-update-events`（per-agent token 每次从状态文件热读）；失败进指数退避，本地 journal 与已上报进度都不丢。
- `self_update.*` 的**热生效目前只在 gateway 帧模式生效**：HTTP 控制面模式下的配置下发走 ops task（`config_push`），不经过 `config.Applier`，因此改 `self_update` 段需要重启 agent。

## 9. 卸载

使用仓库提供的 `uninstall.sh`（`scripts/uninstall.sh`）：

```bash
sudo /opt/manage-agent/uninstall.sh    # 如未拷贝可直接用 tar 里的脚本
# 脚本执行步骤：
# 1) systemctl stop/disable manage-agent
# 2) rm /etc/systemd/system/manage-agent.service + daemon-reload
# 3) chattr -i /opt/manage-agent/（去掉 protect 写保护）
# 4) rm -rf /opt/manage-agent/
```

卸载后 Gateway 侧的 agent_id 将随心跳超时变为 OFFLINE；如需从
task-manager 清理注册记录，使用平台的下线接口。

## 10. 批量部署参考（Ansible）

仅作参考，生产请按自己的 inventory 与密钥规范改写：

```yaml
- hosts: agents
  become: yes
  vars:
    pkg_local: ./bin/manage-agent-linux-amd64.tar.gz
    install_tmp: /tmp/manage-agent-install
  tasks:
    - copy: { src: "{{ pkg_local }}", dest: /tmp/manage-agent.tar.gz }
    - unarchive:
        src: /tmp/manage-agent.tar.gz
        dest: "{{ install_tmp }}"
        remote_src: yes
        creates: "{{ install_tmp }}/install.sh"
    - template: { src: config.yaml.j2, dest: "{{ install_tmp }}/config.yaml" }
    - copy: { src: files/ca.crt, dest: "{{ install_tmp }}/ca.crt" }
    - command: bash install.sh
      args: { chdir: "{{ install_tmp }}" }
```

滚动升级、回滚、预检推荐结合 task 平台任务下发能力实现。
