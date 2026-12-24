# 配置下发与生效回执（manage-agent#27）

> **状态说明（2026-12-24）**：本文描述的是已下线的 TCP 帧模式 `CMD_CONFIG_PUSH` 下发口径。
> 旧 gateway / TCP 模式已随服务端兼容面下线移除（manage-agent#124）；当前唯一模式是 HTTP
> 控制面，配置变更通过运维任务 `config_push`（仓库配置）或直接编辑 `config.yaml` + 重启，
> 不存在帧模式下的配置推送与对账器。下文仅作历史设计记录保留。

本文说明 agent 侧「配置下发 → 真正生效 → 回执」的口径。核心一句话：
**回执必须区分「已生效」「待重启」「被拒绝」，不能只回一个成功/失败。**

## 1. 下发流程

```
控制面 ──CMD_CONFIG_PUSH(inline)──▶ agent
                                  │
                                  ├─ 1. 解析校验（解析不过 → REJECTED，不碰磁盘与运行态）
                                  ├─ 2. 比对新旧配置，算出变更字段
                                  ├─ 3. 热生效（登记过的字段）；失败 → 回滚 → REJECTED
                                  ├─ 4. 原子落盘（写 tmp + rename）；失败 → 回滚 → REJECTED
                                  └─ 5. 推进生效版本号 → 回执
```

顺序刻意是「先热生效、后落盘」：任一步失败都回滚已生效的字段，保证 REJECTED
时**磁盘与运行态都保持原样**——被拒绝的配置绝不会留在磁盘上被下次重启误采纳。

## 2. 回执

回执是 `CmdAckPayload`（帧类型 `TypeCmdAck`）：

| 字段 | 含义 |
| --- | --- |
| `status` | 命令是否被成功执行：`ACK_STATUS_SUCCESS` / `ACK_STATUS_FAILED` |
| `apply_status` | **配置是否真的生效**（仅 CMD_CONFIG_PUSH 使用）：`CONFIG_APPLY_STATUS_APPLIED` / `CONFIG_APPLY_STATUS_PENDING_RESTART` / `CONFIG_APPLY_STATUS_REJECTED` |
| `error_code` | 失败时的稳定错误码（`3`=校验类拒绝，`4`=落盘失败） |
| `error_message` | 失败原因 |
| `result` | JSON 明细（见下） |

`result` 的 JSON 形态：

```json
{
  "status": "PENDING_RESTART",
  "version": "9f2c1a0b4d5e6f70",
  "applied_fields": ["log.level", "heartbeat_interval_sec"],
  "pending_restart_fields": ["data_dir"],
  "reason": "",
  "reject_kind": "",
  "unchanged": false
}
}

- `status`：`APPLIED` / `PENDING_RESTART` / `REJECTED`；
- `version`：本次生效配置的版本号（见 §4）；
- `applied_fields`：已经热生效的字段路径；
- `pending_restart_fields`：需要重启才生效的字段路径；
- `reason` / `reject_kind`：仅 REJECTED 时有值，`reject_kind` 取 `parse` / `apply` / `persist`；
- `unchanged`：本次下发与当前生效配置等价（幂等重放）。

控制面若暂时不读 `apply_status`，解析 `result` 里的 `status` 也能得到同样的结论；
两者都是稳定契约，不会随实现变动。

## 3. 哪些字段能热生效

未登记为热生效的字段**一律**归入 `pending_restart_fields`——宁可让控制面看到
「待重启」，也不谎称已生效。登记在 `cmd/manage-agent/main.go` 的 `applier.RegisterHot`：

| 字段 | 生效方式 |
| --- | --- |
| `log.level` | `log.SetLevel` 立即改日志级别（进程级，跨连接代际有效） |
| `heartbeat_interval_sec` | 写进 `config.Runtime`，心跳下一次就按新间隔排期（心跳上报器每个连接代际重建，值放在进程级状态里才不会在重连后丢失） |
| `taskrunner.workdir_ttl_sec` | `WorkDirCleaner.SetTTL`，下一轮扫描即生效 |
| `taskrunner.workdir_cleanup_interval_sec` | `WorkDirCleaner.SetInterval`，下一轮扫描即生效 |

其余字段（`data_dir`、`cgroup.*`、`log.output`、`fingerprint.*`、`plugins_conf_dir`、
`control_plane.*` 等）需要重启才生效，会在回执里逐项列出。

## 4. 版本号与漂移对账

版本号 = **解析后配置**的规范化 JSON 的 sha256 前 16 位（`config.CanonicalVersion`）。
刻意不直接哈希原始字节：注释、缩进、空行、键序的差异都不应该让版本变——否则
控制面会看到「版本漂移」，而运行时其实什么都没变。

版本号出现在两处：

1. **回执**（`result.version`）：控制面知道「我下发的这版期望值是多少」；
2. **心跳**（`HeartbeatRequest.config_version`）：agent 报「我现在实际生效的是哪版」。
   控制面拿两者对账，就能发现「已下发但未生效」的漂移。

## 5. 幂等

同一份配置重复下发**不产生任何副作用**：版本相同即判定为等价，直接回 `unchanged=true`，
不重复热生效、不重复落盘，也**不会触发额外重启**（agent 自身从不因配置下发而重启；
重启只由控制面显式下发 `CMD_RESTART` 触发）。

## 6. 本次改动的边界

- 本次是**节点侧**改动：回执新增 `apply_status` 字段与 `result` 明细，心跳新增
  `config_version` 字段。两者都是 protobuf 的**新增可选字段**，旧版本控制面会忽略，
  不影响既有链路。
- 控制面侧还需要配套：读 `apply_status` 决定是否提示「需要重启」，并用
  `config_version` 与期望版本对账。这部分在 manage-service 侧，不在本次改动内。
- 旧 TCP 帧模式已下线（#124）；当前 HTTP 控制面模式（唯一模式）下 agent 自身的
  `config.yaml` 不走 `CMD_CONFIG_PUSH`（`config_push` 是仓库配置下发，另一套机制），
  因此本口径仅覆盖历史上的 TCP 帧模式。

## 7. 声明式 Reconcile：节点持续收敛到期望状态（manage-agent#28）

§1-§6 解决「下发一帧如何如实回执」；本节把语义升级为**声明式**：
控制面声明期望状态（期望配置版本），节点持续把自身收敛到该状态，
而不是「推一帧、执行完就不再复核」。

### 7.1 期望状态落在哪

节点侧把控制面期望持久化在**意图日志** `<data_dir>/reconcile/desired.json`：

```json
{
  "version": "9f2c1a0b4d5e6f70",
  "raw": "<CMD_CONFIG_PUSH inline 原始字节>",
  "first_seen": "...",
  "state": "pending | reconciled",
  "attempts": 2,
  "last_error": "..."
}
```

关键时序：`CMD_CONFIG_PUSH` 在调用 Apply **之前**先落意图日志。进程在
「收到期望」与「apply 完成」之间任何一点崩溃，重启后的对账都能从这里补齐
（backfill），不会丢失错过的变更。

### 7.2 对账器做什么（`internal/reconcile`）

每个周期（默认 60s，`reconcile.DefaultInterval`，刻意不进 config.yaml）
以及 **启动时** 和 **每次断线重连成功后**（`Reconciler.Nudge("reconnect")`）
执行一轮 `ReconcileOnce`：

1. **磁盘漂移检测与恢复**：比较磁盘 `config.yaml` 的规范化版本与内存
   生效态（`applier.Version()`，即心跳上报的 `config_version`）。不一致
   （本地篡改、部分写入、磁盘损坏、文件丢失）→ 从内存生效态恢复磁盘
   （`applier.Materialize()` → 原子写回）。幂等：恢复后版本相等，下轮
   不再动作。
2. **期望补齐（backfill）**：意图日志有 `pending` 记录且版本 ≠ 生效版本
   → 重放 `applier.Apply(raw)`；成功（含 PENDING_RESTART）→ 标记
   `reconciled`；被拒 → 保持 `pending` 并按退避重试。
3. **期望版本 == 生效版本** → 标记 `reconciled`（自愈挂起状态），不重放
   —— 对账不产生重复副作用（幂等）。

### 7.3 被拒期望的退避重试

退避以**期望版本**为键（注意：REJECTED 回执里的 `version` 是旧生效版本，
不是被拒期望的版本）：

- `apply` / `persist` 类拒绝：指数退避重试（10s 起步、上限 8min）；
- `parse` 类拒绝：永久错误，不做无谓重试，等控制面修复；
- **rejected-then-fixed**：控制面修复期望（新版本覆盖意图日志）后立即
  重试，不受当前退避窗口约束。

### 7.4 任务补偿：标记 reconciled 与 re-dispatch 的决策口径

配置变更类任务可能被中断（进程崩溃、断线、agent 升级重启）。补偿决策：

- **agent 侧标记 reconciled**：对账器从意图日志自愈并结清记录，
  `Reconciler.RegisterHook` 提供补偿钩子（每次对账路径成功 apply 后回调，
  任务域可在此把被中断的任务标记为 reconciled）。
- **控制面 re-dispatch 安全**：重复下发同一版本是幂等重放（`unchanged=true`，
  见 §5），不重复热生效、不重复落盘。两个方向并存互不产生重复副作用；
  推荐以 agent 侧自愈为主，控制面 re-dispatch 作为超时兜底。
- **PENDING_RESTART 不重放**：剩余字段重启后自然齐平，对账把它视为
  「已生效」，重启只由控制面显式下发 `CMD_RESTART` 触发（见 §5）。

### 7.5 可观测性

- 心跳 `config_version`（§4）= 节点实际生效版本；控制面拿它与期望版本
  对账即可列出「节点 X 落后期望 N 个版本」；
- 意图日志的 `state` / `attempts` / `last_error` 供诊断与展示；
- 对账动作全部有结构化日志（`reconcile:` 前缀）。

### 7.6 边界

- 对账器仅在历史上的 **TCP 帧模式**接线：期望的唯一来源是 `CMD_CONFIG_PUSH`
  落下的意图日志。旧 TCP 模式已下线，当前 HTTP 控制面模式不启动对账器 ——
  运维直接编辑 `config.yaml` 并重启是合法操作，不会被「漂移恢复」回滚。
- 任务侧（run_artifact / upgrade 等的「该跑而没跑」补偿）由 Task Domain
  的状态机承接（tuxbuddy/manage-service#3），本节只覆盖配置面，并提供
  `ConvergenceHook` 作为任务补偿的接线点。
