# 配置下发与生效回执（manage-agent#27）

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
  "pending_restart_fields": ["gateway_addrs"],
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

其余字段（`gateway_addrs`、`data_dir`、`cgroup.*`、`log.output`、`collector.*`、
`large_data.*`、`fingerprint.*`、`plugins_conf_dir`、`control_plane.*` 等）需要
重启才生效，会在回执里逐项列出。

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
- HTTP 控制面模式（`control_plane.enabled`）下，agent 自身的 `config.yaml` 不是通过
  `CMD_CONFIG_PUSH` 下发的（该模式下的 `config_push` 是仓库配置下发，另一套机制），
  因此本口径只覆盖 TCP 帧模式。
