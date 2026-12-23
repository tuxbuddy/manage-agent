# manage-agent 独立自助升级方案（self-update）设计规格

- 状态：草案，待评审
- 日期：2026-12-13
- 范围：`manage-agent` 仓（`github.com/tuxbuddy/manage-agent`）
- 关联 issue：#4（security(upgrade): 升级包签名校验与失败自动回滚，P0，OPEN）

---

## 1. 背景

manage-agent 目前有三条互不统口的升级路径：

| 路径 | 入口 | 校验 | 落点 | 前置依赖 |
|---|---|---|---|---|
| ① 旧 gateway TCP 帧 | `TASK_PUSH kind=upgrade` → `internal/action/router.go:173` → `internal/upgrade/upgrader.go:148` | MD5（`internal/upgrade/upgrader.go:225`） | chmod → rename → 延迟 `exit(0)`，由 systemd 拉起 | gateway 在线 + Artifact 帧协议 |
| ② HTTP 控制面 ops task | `internal/httpreport/ops_exec.go:398` `executeUpgrade` | SHA256（`internal/httpreport/ops_exec.go:415`） | `<exe>.new` → rename → 返回 `restart:true` → `internal/httpreport/background.go:43` `exitProcess(0)` | 控制面在线 + `control_plane.allow_upgrade` 开启 |
| ③ 运维侧 SSH 脚本 | `manage/scripts/upgrade-agent-fleet.sh`（`manage` 仓） | 人工比对 sha256 | 备份 → 换二进制 → 回滚脚本 | 每台主机 SSH 凭据 |

路径 ③ 是当前 19 台集群外 Kylin aarch64 裸机的实际做法（0.1.1 → 0.2.0），其结论记录在 `manage/docs/agent-fleet-upgrade.md` 第 2 节：「走 SSH 逐台滚动 + 脚本校验，控制面只读不要写」。这条路径的问题在历史上已经暴露过：22 台里有 2 台始终没能升级，原因不是版本问题，而是**访问权限与克隆机 machine-id 冲突**。

### 1.1 现状缺口（代码证据）

1. **校验可绕过**：`internal/httpreport/ops_exec.go:692-696` 中 `verifySHA256(path, "")` 直接 `return nil` —— 期望值为空即不校验。
2. **只有哈希、没有签名**：哈希值本身来自控制面下发的 payload，链路被投毒时校验同样通过。控制面侧已有签名能力（`manage-service` 的 `internal/app/repository/signature.go`），agent 侧未使用。
3. **两通道口径不一致**：①用 MD5、②用 SHA256；幂等判定也不一致 —— ①靠 MD5 命中判 `already_latest`（`internal/upgrade/upgrader.go:196`），②完全不比较版本，同版本重复下发会照样覆盖二进制并触发重启。
4. **无回滚点**：两条通道替换后都不保留上一版二进制，升级失败没有自愈路径。
5. **没有"期望版本"这一概念**：控制面只有 artifact 上传/下载（`manage-service/internal/transport/http/parity/artifact.go`），没有可供 agent 主动拉取的版本清单；`manage/release.yaml` 是组织级发布清单，未对外暴露为 agent 可拉取的接口。

## 2. 目标与非目标

### 2.1 目标

- **G1 自助升级**：agent 主动拉取版本清单，命中策略后自行完成 下载 → 校验 → 原子替换 → 重启 → 健康确认 → 失败自动回滚，**全程不依赖控制面下发任务，也不依赖 SSH**。
- **G2 强制校验**：新通道对制品执行 **sha256 必填 + ed25519 签名必填**，任一缺失或不匹配即拒绝升级并保留当前版本。不得复用旧通道「期望值为空即放行」的行为。
- **G3 失败可自愈**：升级后进程起不来（崩溃循环）或启动自检不通过，节点自动回退到上一可用版本，且同一目标版本不会被自动重试。
- **G4 幂等**：同一目标版本重复触发是 no-op，不重复下载、不重复替换、不触发重启。
- **G5 离线可查**：升级事件（发起 / 成功 / 回滚 / 拒绝）落本地 journal，断网期间不丢，联网后可补报。
- **G6 默认关闭**：与仓库既有纪律一致（`execute_commands`、`enable_ops`、`allow_upgrade`、`allow_restart` 均默认关闭），自助升级默认 `enabled: false`，需显式开启。

### 2.2 非目标（本期明确不做）

- 不改旧通道 ① ② 的行为与接口，不做三条通道的收口统一（另立一期）。因此 **P0 issue #4 中「旧通道校验可绕过」的部分在本期之后仍然存在**，见 §15。
- 不做控制面侧的灰度批次编排（canary / 分批推进 / 自动闸门）。本期 agent 侧只提供"版本上限钉死"能力，批次编排留待控制面。
- 不做插件（`plugins/*`）的独立升级与版本协商（对应 issue #6）。本期插件仍随主二进制分发。
- 不做 A/B 双槽常驻。回滚采用「保留上一版二进制 + 启动期判定」的单槽方案。
- 不支持容器（DaemonSet / docker）形态的自更新 —— 容器里二进制来自镜像，替换容器可写层会在 Pod 重建后丢失，判定与行为见 §8.6。

## 3. 总体方案

### 3.1 流程

```
   ┌───────────────────────── 节点侧（manage-agent） ─────────────────────────┐
   │                                                                          │
   │  自更新协程（独立 goroutine，不阻塞心跳）                                  │
   │    │                                                                     │
   │    ├─(1) 拉取清单  GET <manifest_url>  →  <data_dir>/selfupdate/manifest.json
   │    ├─(2) 选版本    版本比较 + channel + arch 策略                        │
   │    ├─(3) 下载      → <data_dir>/selfupdate/staging/<ver>.bin（边下算 sha256）
   │    ├─(4) 校验      sha256（必填） + ed25519 签名（必填） + ELF/架构检查      │
   │    ├─(5) 替换      备份当前二进制 → <install>/manage-agent.prev           │
   │    │              写 pending.json → rename staging → 当前二进制            │
   │    │              exit(0)  ⇒ systemd(Restart=always, RestartSec=3) 拉起    │
   │    │                                                                     │
   │  启动期自愈（进程启动时执行）                                             │
   │    ├─ 读到 pending.json：本次是"升级后的第一次启动"                       │
   │    ├─ 启动自检通过（配置可解析 / 关键目录可写 / 插件可加载）                │
   │    │     → 写 success 标记，删除 pending.json，事件记 journal               │
   │    └─ 自检失败 或 attempts ≥ 2（崩溃循环）                                │
   │          → 用 manage-agent.prev 覆盖当前二进制 → exit(0)                  │
   │          → 写 blocked.json（该版本不再自动重试）→ 事件记 journal          │
   └──────────────────────────────────────────────────────────────────────────┘
```

> 适用形态：systemd 直装的裸机 / VM。容器（DaemonSet）形态下二进制来自镜像，本方案不适用，判定与拒绝行为见 §8.6。

### 3.2 组件划分

新包 `internal/selfupdate`，与 `internal/upgrade`（旧 TCP 通道）、`internal/httpreport`（ops task 通道）**并列而不互相依赖** —— 自更新通道要在控制面完全不参与的情况下独立工作。

| 文件 | 职责 | 依赖 |
|---|---|---|
| `internal/selfupdate/manifest.go` | 清单结构定义、解析、校验、条目选择（版本/channel/arch/上限） | `internal/version`、无外部依赖 |
| `internal/selfupdate/keys.go` | keyring 加载、key_id 索引、交叉签名信任、吊销、文件热加载 | `crypto/ed25519` |
| `internal/selfupdate/verify.go` | sha256 必填校验、ed25519 验签、ELF 头与架构检查 | `crypto/ed25519` |
| `internal/selfupdate/download.go` | HTTP(S) 下载（断点续传、边下算 hash、超时、磁盘预检） | `net/http` |
| `internal/selfupdate/swap.go` | 备份、原子替换、回滚（`rename` 优先，失败用 copy+fsync） | 标准库 |
| `internal/selfupdate/health.go` | 启动期自检、pending/attempts 判定、成功标记、回滚触发 | 标准库 |
| `internal/selfupdate/journal.go` | 事件流水（JSONL）、幂等上报队列 | 标准库 |
| `internal/selfupdate/loop.go` | 周期编排、指数退避、缓存清单兜底 | 以上各包 |
| `internal/config/config.go` | 新增 `SelfUpdateConfig` | — |
| `cmd/manage-agent/main.go` | 启动 loop + 启动期自愈钩子 | `internal/selfupdate` |

### 3.3 为什么不复用旧通道的升级器

旧 `internal/upgrade` 的 `ArtifactClient` 依赖 gateway 帧协议（`internal/upgrade/client.go` 注册 0x30–0x3F 帧处理器），在 HTTP 控制面模式下不可用；旧通道的 `Reporter` 语义也绑在 task 平台的 `task_targets.result` 上。自更新通道没有"任务"概念，事件走本地 journal，因此单独成包是最小耦合的做法。

## 4. 清单契约

### 4.1 结构

```json
{
  "schema": "agent-release-manifest/v1",
  "channel": "stable",
  "generated_at": "2026-12-13T10:00:00Z",
  "releases": [
    {
      "version": "0.3.0",
      "os": "linux",
      "arch": "arm64",
      "url": "https://dl.example.com/tuxbuddy/manage-agent/0.3.0/manage-agent-linux-arm64",
      "sha256": "6eb16d470787e4428b766e5b17478408e824b2793dcf9945a2f5d202f69eaff6",
      "size": 13208688,
      "signature": "BASE64_ED25519_DETACHED",
      "key_id": "3f2a91c0b7d45e68",
      "released_at": "2026-12-13T09:00:00Z",
      "min_agent_version": "0.2.0",
      "notes": "修复补丁采集裸机分支"
    }
  ]
}
```

字段约定：

- `schema` 固定为 `agent-release-manifest/v1`，不匹配直接拒绝。
- `channel`：`stable` / `beta`。agent 只认自己在配置里声明的 channel。
- `os` / `arch`：agent 按自身运行平台（`runtime.GOOS` / `runtime.GOARCH`）精确匹配，不匹配即跳过该条目。
- `url`：制品直链。允许是带签名 query 的临时直链，**不要求经过控制面任务系统**，从而保证「控制面任务系统不可用时仍能升级」。
- `sha256`：**必填**，空值即拒绝该条目（不复刻 `internal/httpreport/ops_exec.go:692-696` 的空值放行）。
- `signature`：**必填**，对 `releases[]` 单个条目的规范化字节做 ed25519 分离签名（不是对整个 manifest 签名，见 §4.2）。
- `key_id`：签名所用公钥的标识，对应 keyring 中的条目。
- `min_agent_version`：可选，低于该版本的 agent 不得升级到本条目（防止老版本升到需要新协议的新版本）。
- `size`：可选，用于下载前的磁盘预检。

### 4.2 为什么按条目签名而不是整个 manifest 签名

整体签名要求每次发布都重新签名整个清单，且新增一个版本就要重签所有历史条目；按条目签名则支持「离线签名、增量发布」：发布方在本地用私钥对每个新条目签名，把签好的条目追加进清单即可，签名动作不需要联网服务。清单本身的完整性由 HTTPS 传输 + 清单内每个条目的签名共同保证 —— 攻击者篡改清单无法伪造条目签名，只能通过拒绝服务让 agent 不升级（fail-safe，不会导致节点被投毒）。

### 4.3 规范化签名原文

签名原文 = 该条目的**确定性 JSON 序列化**（键按字典序、无多余空白、UTF-8、无 `null` 字段）。实现上定义一个 `canonicalBytes()` 函数，对同一逻辑条目恒定产出相同字节，并在单测中用固定向量锁定（改动即测试失败）。

## 5. 签名密钥与轮换

### 5.1 keyring

- keyring 文件路径由配置项 `self_update.keys_file` 指定，默认 `/opt/manage-agent/data/release-keys.pem`。
- 格式：PEM 文本，每个公钥一个 `PUBLIC KEY` block。**key_id = 该公钥 DER 字节的 SHA-256 十六进制前 16 位**（与 agent 既有 `config_version` 的「规范化 JSON sha256 前 16 位」风格一致），条目里的 `key_id` 与指纹匹配才算命中。
- 吊销：同目录放 `release-keys.revoked`（每行一个 key_id），命中的 key_id 直接拒绝。
- 热加载：每次校验前读文件并按 mtime+size 缓存，文件变化即重载 —— 换 key 只需替换文件，不必重启 agent。

### 5.2 轮换与交叉信任

新 key 的信任传递规则：keyring 中若存在一个**已信任且未被吊销**的 key 持有者，用它签名的「新公钥引入声明」可被接受，声明内容为 `new_pubkey_pem + signature_by_old_key + new_key_id`。这样轮换不需要重新分发整个 keyring；同时吊销旧 key 后，旧 key 签的条目即刻失效（吊销列表是本地运维可写的，节点不依赖在线服务）。

### 5.3 私钥存放

私钥不进入任何仓库，存放于发布方离线环境（或 CI 的受控 secret），签名动作在发布流程中显式执行。`manage` 仓的 `scripts/sign-artifacts.sh` 已有制品签名脚本，本期可复用其形态，但签名算法与 keyring 约定以本规格为准。

## 6. 版本选择策略

选择发生在每次轮询，命中条件全部满足才进入下载：

1. `self_update.enabled == true`；
2. 条目 `os`/`arch` 与运行平台一致；
3. 条目 `channel` 与配置的 channel 一致；
4. 条目版本 > 当前运行版本（`internal/version.Version`，无 semver 依赖，自实现比较器：可选 `v` 前缀、数字段逐段比较、预发布段 `-alpha` 视为低于同数字正式版）；当前版本缺失时视为 `0.0.0`；
5. 条目版本 ≤ `self_update.max_version`（可选，运维用于钉住上限）；
6. 当前版本 ≥ 条目 `min_agent_version`（可选）；
7. 该 (版本, sha256) 不在 `blocked.json` 里（回滚熔断，见 §8.4）；
8. `allow_downgrade == false`（默认）时，低于当前版本的条目一律忽略。

**幂等**：若最高可选条目版本 == 当前版本 → 判定为 no-op，记录一条 `noop` 事件（journal），不下载、不替换、不重启。

**预发布版本**：仅当配置 channel 为 `beta` 时才允许选中带预发布后缀的版本。

## 7. 下载与校验

### 7.1 下载

- 目标路径：`<data_dir>/selfupdate/staging/<version>-<sha256前8位>.bin`；下载过程中先写同名的 `.part` 文件，边下边算 sha256，校验通过后 rename 为正式名（与最终安装目录不同分区时，最后一步用 copy + fsync + rename 落地，见 §8）。
- 边下边算 sha256，避免二次读盘。
- 支持 `Range` 断点续传：断点文件保留 `.part` 后缀，重试时续传。
- 超时默认 15 分钟（`self_update.download_timeout_sec`），可配。
- 磁盘预检：可用空间 < `max(size*2, min_free_mb)` 时直接放弃本轮并退避。
- TLS：必须校验证书；使用 `self_update.ca_file`（可为空 → 用系统根证书）。`insecure_skip_verify` 允许但**默认 false**，开启需在 journal 里留审计事件。

### 7.2 校验（三道闸门，缺一不可）

1. **sha256**：期望值非空，且与实际字节流摘要一致；不一致 → 删除 `.part`，记 `verify_failed`，保留当前版本。
2. **ed25519 签名**：用 keyring 中 `key_id` 命中的公钥验签条目规范化字节；验签失败 / key_id 未知 / key 已吊销 → 拒绝，记 `signature_rejected`。
3. **制品形态**：检查 ELF magic 与 e_machine 与 `arch` 一致，且文件大小与 `size`（若给出）一致 —— 防止把脚本或别架构的二进制换上去。

任一闸门失败：**不触碰当前二进制**，写 journal 事件，退出本轮。

## 8. 替换与回滚

### 8.1 替换

```
1) 下载产物已在 staging 且三道闸门通过
2) 备份：copy 当前二进制 → <install>/manage-agent.prev.tmp → rename → manage-agent.prev
   ★ 安装目录被 `chattr +i` 锁住（`cmd/manage-agent/main.go` 既有行为，仅 gateway 模式），
   写文件前必须开「可写窗口」。落地口径为**条件式**（`protect.WithWriteWindow`，窗口归 chattr 语义的属主包）：
   先用 `lsattr -d` 判定目录确实带不可变位才 `chattr -i` → 写 → `chattr +i` 恢复；
   普通目录上是纯 no-op。刻意不做无条件 `+i` —— HTTP 控制面模式的安装目录本就不该被锁，
   无条件恢复会把它意外锁上（保护动作 `protect.Protect` 只在 gateway 模式执行）。
3) 写 pending.json（原子写：tmp + rename）：
   { "from_version", "to_version", "sha256", "key_id", "prev_path",
     "installed_at", "attempts": 0, "boot_id": <本次启动 id> }
4) rename staging → 当前二进制（同分区 rename 原子；若跨分区则 copy+fsync+rename）
5) 写 last.json（记录已替换、待健康确认）
6) 写 journal 事件 `replaced`
7) exit(0) ⇒ systemd 拉起新进程（Restart=always, RestartSec=3）
```

### 8.2 启动期自愈

新进程启动时（`cmd/manage-agent/main.go` 早期，早于对外服务）：

- 若 `pending.json` 不存在 → 正常启动。
- 若存在（无论 `state` 是 `pending` 还是 `rolled_back`）：
  - `state == "rolled_back"` → 说明这是回滚后的启动，走正常启动路径，不再累加 `attempts`、不再触发回滚；
  - `state == "pending"` 时：`attempts += 1` 并落盘；
  - 若 `attempts >= 2`（说明上一轮启动没能走到成功标记，属于崩溃循环）→ **立即回滚**（§8.3），不再走自检；
  - 否则执行启动自检：配置文件可解析、`data_dir` 可写、必需插件可加载、运行版本 == `to_version`。通过 → 写 `success.json`、删除 `pending.json`、journal 记 `succeeded`；失败 → **立即回滚**。

回滚完成后进程 `exit(0)`，由 systemd 拉起旧版本（此时 `pending.json` 已被标记为 rolled_back，`attempts` 不再累加，因此不会反复回滚）。

### 8.3 回滚动作

1. 用 `pending.json` 里的 `prev_path` 覆盖当前二进制（copy → fsync → rename 原子换回）。
2. 把 `pending.json` 的 `state` 改写为 `rolled_back`（保留 `from_version`/`to_version` 供追溯），此后启动不再累加 `attempts`、不再触发回滚。
3. 写 `blocked.json`：记录 `(to_version, sha256, reason, time)`，该版本此后不再自动重试（§6 条件 7）。
4. journal 记 `rolled_back`。
5. `exit(0)` 让 systemd 拉起旧二进制；旧版本启动时 `pending.json` 已是 `rolled_back`，走正常启动路径。

### 8.4 熔断

`blocked.json` 为 JSON 数组，最多保留最近 20 条。同版本若在 `blocked.json` 中，无论清单如何变化都不再自动升级；解除只能由运维显式删除该条目 —— 避免「升级 → 崩溃 → 回滚 → 又升级 → 又崩溃」的循环。

### 8.5 与控制面 upgrade 任务的并发

自更新与控制面 `upgrade` 任务都会替换同一个二进制。本期自更新使用文件锁 `<data_dir>/selfupdate/upgrade.lock`（flock）自保护；**旧通道 ① ② 本期不接入这把锁**，因此明确约束：**同一节点不得同时开启 `control_plane.allow_upgrade` 与 `self_update.enabled`**。把旧通道接入同一把锁列入 §15 的后续项。

### 8.6 容器形态下必须拒绝自更新

集群内节点以 privileged DaemonSet 承载（`manage/k8s/base/manage-agent.yaml`）：agent 二进制来自镜像内的 `/usr/local/bin/manage-agent`，而 `/opt/manage-agent` 是 hostPath 挂载的**数据目录**（`agent-root` 卷挂到 `/opt/manage-agent`），并不是二进制所在位置。因此在容器里：

- 替换自身二进制只改到容器可写层，Pod 重建后即回到镜像版本 → 出现「报成功、实际回退」的假象；
- 没有 systemd，`exit(0)` 由 kubelet 重建容器，同样回到镜像版本；
- `.prev` 回滚点在容器重建后不存在，回滚语义失效。

**判定规则**（`internal/selfupdate` 的 `detectContainer()`，纯函数、可单测）：命中任一即判定为容器形态 ——

- `/.dockerenv` 存在；
- `/run/.containerenv` 存在；
- `/proc/1/cgroup` 含 `docker`、`kubepods`、`containerd`、`libpod` 之一；
- 环境变量 `KUBERNETES_SERVICE_HOST` 非空。

**行为**：容器形态下自更新通道**不执行替换**，只记一条 `deferred` 事件（detail 说明「容器形态，升级须走镜像滚动」），本轮直接跳过。

配置项 `self_update.allow_in_container` 默认 `false`；即使显式置为 `true` 也只记警告并继续拒绝 —— 该形态下自更新没有正确语义，放开留给将来明确支持容器内自更新时再做。

**结论**：本方案的有效目标形态是 **systemd 直装的裸机 / VM**（集群外那 19 台）；集群内 DaemonSet 节点的升级仍走镜像滚动（`manage` 仓 `scripts/rollout-agent-fleet.sh` 与 `kubectl rollout`）。

## 9. 状态、幂等与事件

### 9.1 本地文件布局

```
<data_dir>/selfupdate/
├── manifest.json         最近一次成功拉取并解析通过的清单（缓存兜底）
├── manifest.json.part    拉取中的临时文件
├── pending.json          升级意图 + 启动计数（升级未确认时存在）
├── success.json          最近一次成功升级的记录
├── last.json             最近一次替换动作
├── blocked.json          熔断列表
├── upgrade.lock          flock 互斥锁
├── journal.jsonl         事件流水（每行一个 JSON）
├── report.offset         已上报到控制面的 journal 字节偏移（补报断点）
└── staging/              下载暂存
```

### 9.2 事件字段

每条事件：`ts`、`event`（`fetched` / `manifest_failed` / `selected` / `noop` / `downloading` / `download_failed` / `verify_failed` / `signature_rejected` / `replaced` / `succeeded` / `rolled_back` / `blocked` / `deferred`）、`from_version`、`to_version`、`sha256`、`key_id`、`channel`、`detail`。

事件 id = `sha256(version + sha256 + event + ts)`，用于上报幂等去重。

### 9.3 上报

- 本地 journal 永远先写（离线可查是硬要求）。
- 补报由 `selfupdate.Reporter` 实现：按 **journal 字节偏移**重放，而不是独立待发队列 —— journal 是事件唯一真相源，偏移重放天然幂等。
- 端点为 `<base_url>/api/v1/agents/:id/self-update-events`，带 per-agent token；token 每次上报从 `http-agent-state.json` **热读**（控制面重注册换 token 后不会失效）。
- 偏移只在整批 POST 成功后推进；失败从断点重放，末尾半行留到下一轮，坏行跳过，journal 被截断/外部改写时偏移重置从头重放 —— **重复上报由服务端按 (agent_id, event_id) 唯一索引去重**，重放是安全的。
- 上报失败不阻塞本地流程（指数退避 1m → 30m 封顶）；**控制面端点已在 M4 落地**（manage-service PR #14）。

## 10. 配置项

```yaml
self_update:
  enabled: false                # 默认关闭，需显式开启（G6）
  manifest_url: ""              # 必填（enabled=true 时）；支持直链
  channel: "stable"             # stable | beta
  keys_file: "/opt/manage-agent/data/release-keys.pem"
  revoked_keys_file: "/opt/manage-agent/data/release-keys.revoked"
  ca_file: ""                   # 为空则用系统根证书
  insecure_skip_verify: false
  poll_interval_sec: 3600      # 轮询周期，最小 300
  jitter_sec: 300               # 抖动，避免全量节点同时拉取
  download_timeout_sec: 900
  min_free_mb: 200              # 下载前可用空间下限
  max_version: ""               # 可选，钉住版本上限（灰度人工闸门）
  allow_downgrade: false
  allow_in_container: false     # 容器形态下自更新没有正确语义，恒拒绝（§8.6）
  health_check_timeout_sec: 120 # 预留：当前健康确认由「启动自检 + 启动次数」判定，此项无效
  max_boot_attempts: 2          # 超过即判定崩溃循环并回滚
  report_to_control_plane: true # 把 journal 事件补报给控制面（缺省 true；journal 本地先写）
  manifest_auth_token: ""       # 可选，作为 X-Agent-Token 拉清单
```

配置热加载：agent 的配置热更新走 `internal/config/apply.go` 的 `Applier`，**只有显式 `RegisterHot` 登记过的字段才会热生效**，未登记字段一律判为「需重启才生效」（`apply.go:98-107`，这是仓内既定安全默认值）。因此 `self_update` 段需要在接线时逐字段登记热生效回调（`self_update.enabled`、`self_update.channel`、`self_update.poll_interval_sec`、`self_update.max_version` 等）：

> **落地时的边界（实测）**：`Applier` 只在 gateway 帧模式接线（`cmd/manage-agent/main.go` 的 `CMD_ConfigPushHandler`）；HTTP 控制面模式下的配置下发走 ops task（`config_push`），**不经过 `Applier`**，因此 `self_update.*` 的热生效目前只在 gateway 帧模式成立，HTTP 模式改这段需要重启 agent。这不是本方案引入的缺口，而是 HTTP 模式尚未接入 `config.Applier` 的既有事实。

- 登记为热生效的字段：控制面下发后立即改变运行态，无需重启；
- 未登记的字段（如 `manifest_url`、`keys_file`）：控制面回执为 `PENDING_RESTART`，重启后生效 —— 这一点不得谎称已生效。

## 11. 接线与运行时序

- `cmd/manage-agent/main.go`：在配置加载之后、对外服务之前调用 `selfupdate.Bootstrap(ctx, cfg)` —— 负责启动期自愈判定（pending 检查 / 回滚），返回后若需要回滚则直接退出。
- 自更新 loop 作为独立 goroutine 启动，与心跳/命令/ops 轮询互不阻塞；与 ops 任务通道共享 HTTP transport。
- 轮询采用指数退避：失败 1m → 2m → 4m → … → 30m 封顶；成功后回到 `poll_interval_sec`。
- 清单拉取失败时：使用缓存 `manifest.json` 继续判定（缓存条目同样带签名，安全性不降级）；缓存也过期（`generated_at` 超过 7 天）则只做 no-op 并退避。

## 12. 安全考量

| 风险 | 对策 |
|---|---|
| 清单被篡改 | 条目级 ed25519 签名，篡改即无法伪造条目；整体篡改只导致拒绝升级 |
| 制品被投毒 | sha256 + 签名 + ELF/架构三重校验，任一不符即拒绝 |
| 传输被中间人 | 必须 HTTPS + 证书校验；`insecure_skip_verify` 默认关，开启记审计事件 |
| 下载 URL 被利用（SSRF/内网探测） | URL 仅来自**已签名条目**，agent 不接受任何其他来源的下载地址；允许的 scheme 仅 `https`（可选 `http` 仅限显式白名单，不在本期范围） |
| 落盘路径穿越 | staging/backup 路径全部由 agent 自己拼装，不使用清单中的任何路径字段；文件名只允许 `[0-9A-Za-z._-]` |
| 磁盘打满 | 下载前空间预检 + staging 目录清理（保留最近 1 个产物） |
| 反复重启打爆 CPU | `max_boot_attempts` 熔断 + `blocked.json` 阻断自动重试 |
| 权限 | agent 以 root 运行（现状 unit 无 `User=`），备份/替换保持原文件属主与权限（0o755） |

## 13. 测试与验收判据

### 13.1 单元测试（`go test ./... -race`）

| 用例 | 判据 |
|---|---|
| 版本比较 | `0.3.0 > 0.2.9`；`0.10.0 > 0.9.0`（非字典序）；`0.3.0-alpha < 0.3.0`；`v0.3.0 == 0.3.0` |
| 清单解析 | schema 不匹配拒绝；缺 `sha256` 拒绝；缺 `signature` 拒绝；arch 不匹配跳过 |
| 条目选择 | channel 不匹配跳过；`max_version` 生效；`min_agent_version` 生效；同版本 → no-op |
| 验签 | 篡改条目 → 失败；篡改二进制 → 失败；key_id 未知 → 失败；已吊销 key → 失败；交叉签名新 key → 通过；规范字节向量锁定 |
| 空值 | `sha256=""` 必须被拒绝（**回归锁：防止复刻 `ops_exec.go:692-696` 的空值放行**） |
| 下载 | 断点续传（`Range`）；中途断网后可续；超时返回；磁盘不足时放弃 |
| 替换 | rename 成功；跨分区走 copy+fsync+rename；替换失败时旧二进制完好 |
| 回滚 | `attempts=1` 且自检失败 → 回滚；`attempts>=2` → 直接回滚；回滚后版本等于 `from_version`；写入 `blocked.json` |
| 熔断 | 被 blocked 的版本即使出现在清单中也不选中 |
| 幂等 | 同版本重复执行 → 第二次 no-op，二进制 mtime 与内容均不变，不触发退出 |
| 离线 | 清单拉取失败时使用缓存；缓存过期则 no-op；控制面完全不可达时不影响 agent 其他功能 |

### 13.2 集成测试

- 在临时目录构造"旧二进制 → 新二进制 → 启动 → 自检失败 → 回滚"完整回路：以子进程方式运行被测二进制，替换后由父进程模拟 systemd 拉起，断言最终落盘的二进制是旧版本。
- 崩溃循环场景：子进程启动即退出，循环 2 次，断言自动回滚且不再重试。

### 13.3 门禁

`gofmt -l` 无输出、`go vet ./...` 通过、`go test ./... -race -count=1` 全绿；`internal/selfupdate` 包行覆盖率 ≥ 80%。

### 13.4 现网验收（M5）

- **1 台集群外 Kylin aarch64 裸机（systemd 形态）**验证完整链路：拉清单 → 下载 → 三重校验 → 替换 → systemd 拉起 → 健康确认 → journal 落盘；全程不依赖 SSH、不依赖控制面任务。
- **k3s43 集群 1 个节点（DaemonSet 形态）**验证**拒绝路径**：断言不发生二进制替换、journal 出现 `deferred` 事件、镜像版本不变（见 §8.6）。
- 故障注入：投放 sha256 不匹配的制品 → 断言拒绝升级、版本不变、journal 有 `verify_failed`；投放签名错误的条目 → 断言拒绝；投放非 ELF 文件 → 断言拒绝。

## 14. 分期里程碑

| 里程碑 | 内容 | 出口判据 |
|---|---|---|
| M1 | 本规格评审通过 | 用户确认口径 |
| M2 | `internal/selfupdate` 核心包（manifest/keys/verify/download/swap/journal）+ 全量单测 | 单测全绿，未接线 |
| M3 | 接线：配置项、loop、启动期自愈与回滚、`etc/config.yaml.example` 与 `docs/deployment.md` 更新 | 集成测试（升级 + 回滚两回路）通过 |
| M4 | 控制面侧：清单发布端点与制品直链、事件上报端点（可由 `manage/release.yaml` 派生清单，避免第二个真相源） | 端点可用，事件可上报 |
| M5 | 现网灰度验证（集群 1 节点 + 1 台裸机 + 故障注入） | 验收判据全过 |

## 15. 后续项（不在本期）

1. **旧通道收口**：把 `internal/upgrade`（MD5）与 `internal/httpreport/ops_exec.go`（SHA256 空值放行）统一到 `internal/selfupdate/verify` 的强制校验口径，并接入同一把升级锁 —— 这是关闭 P0 issue #4 的剩余部分。
2. **控制面灰度批次**：清单分批发布 + 准入闸门 + 自动回滚策略。
3. **插件独立升级**：插件版本化与能力协商（issue #6）。
4. **A/B 双槽**：常驻双版本槽位，升级失败无需替换文件即可切回。
5. **预留配置项**：`health_check_timeout_sec`（健康确认时间窗）本期**未接线**，设置它不会有任何效果；`report_to_control_plane`（事件上报）已在 M4 实装。

## 16. 现状证据索引

| 结论 | 位置 |
|---|---|
| 旧 TCP 通道入口与串行化 | `internal/action/router.go:173-200` |
| 旧 TCP 通道 MD5 校验与替换 | `internal/upgrade/upgrader.go:196-240` |
| 旧 TCP 通道退出交 systemd | `internal/upgrade/upgrader.go:270-282` |
| HTTP 通道 upgrade 执行 | `internal/httpreport/ops_exec.go:398-432` |
| **空 sha256 放行** | `internal/httpreport/ops_exec.go:692-696` |
| HTTP 通道重启语义 | `internal/httpreport/background.go:38-46` |
| systemd 拉起契约 | `scripts/manage-agent.service`（`Restart=always`、`RestartSec=3`） |
| 高危能力默认关闭的既有纪律 | `internal/config/config.go:45-90` |
| SSH 滚动升级现状与结论 | `manage/docs/agent-fleet-upgrade.md` 第 2 节 |