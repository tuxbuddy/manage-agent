# 升级包签名校验与失败自动回滚（issue #4）

节点侧两条升级链路——任务通道（`internal/upgrade`，TCP TASK_PUSH 的
`UpgradeAction`）与 HTTP 运维通道（`internal/httpreport` 的 `upgrade`
动作）——在替换二进制前统一强制：

1. **签名校验**（ed25519，复用 `internal/selfupdate` 的 Keyring 原语）；
2. **完整性校验**（md5 兜底 + sha256 强制，HTTP 通道 sha256 缺失直接拒绝）；
3. **回滚点 + pending 状态 + 审计事件**（失败自动回滚，幂等重放）。

## 1. 签名契约

发布方（manage-service 仓库侧 signature/signing）用 ed25519 私钥对
**升级动作的确定性序列化**签名，agent 用公钥集合（Keyring）校验。签名
原文由 `upgrade.CanonicalUpgradePayload` 定义：

```json
{"artifact_id":"9","target_version":"v2","md5":"...","sha256":"...","size":4096}
```

- 字段顺序固定；摘要统一小写；缺省字段不参与签名（`omitempty`）。
- `artifact_id` 统一为十进制字符串（HTTP 通道的 uint64 转字符串后参与签名）。
- 签名是 base64 编码的 ed25519 分离签名；`key_id` = 公钥 SPKI(DER) 的
  SHA-256 前 16 位（与 `selfupdate.KeyIDFor` 一致）。
- 两条通道共用同一签名原文：发布方签一次，两条链路互认。

### 任务通道（TCP UpgradeAction）

任务 JSON 直接扩展四个可选字段（proto 无需变更，router 按 JSON 解码，
旧载荷缺省零值向后兼容）：

```json
{"artifact_id":"9","target_version":"v2","md5":"...","sha256":"...",
 "size":4096,"signature":"<base64>","key_id":"<16hex>"}
```

### HTTP 运维通道（upgrade payload）

```json
{"artifact_id":9,"url":"https://...","sha256":"...","version":"v2",
 "signature":"<base64>","key_id":"<16hex>"}
```

## 2. 强制策略（fail closed）

| 场景 | 行为 |
| --- | --- |
| HTTP 通道配置了 `control_plane.upgrade_keys_file` | 必须携带有效签名 + sha256，否则拒绝并回执 `failed` |
| HTTP 通道 `control_plane.upgrade_require_signature: true` | 即使尚未配置公钥，无签名任务也拒绝 |
| 任务通道：二进制同目录存在 `upgrade-keys.pem`（或 Config.KeysFile 配置） | 必须携带有效签名 + sha256，否则回执 `signature_missing` / `signature_invalid` |
| HTTP 通道 sha256 缺失 | 一律拒绝（不再复刻「空值放行」） |
| key_id 未知 / 已吊销 / 签名不匹配 | 拒绝，节点版本不变，产生审计 |

拒绝路径的审计：任务通道回执 `reason = signature_missing |
signature_invalid | sha256_mismatch` 并写结构化日志；HTTP 通道回执
`failed` + 原因；两条通道都会把关键事件写入审计流水（见 §4）。

## 3. 公钥轮换与吊销

- 公钥文件是 PEM 集合，可含多把 `PUBLIC KEY`（ed25519）块。
- HTTP 通道每次升级重新加载（`selfupdate.KeyringStore` 按 mtime 热加载）；
  **替换文件即完成轮换，无需重启 agent**。
- 吊销列表每行一个 key_id（`#` 为注释），命中的 key 立即失效——旧包
  （用已吊销私钥签的）再次下发会被拒绝。
- 任务通道的 `Config.KeysFile / RevokedKeysFile` 同构；未配置时探测
  二进制同目录的 `upgrade-keys.pem`。

## 4. 回滚点与失败自动回滚

替换前先把当前二进制备份为回滚点 `<exec>.rollback`（`selfupdate.Swapper`
原子复制；备份失败直接拒绝升级——没有回滚点的升级不允许进行），并在
状态目录写 `upgrade-pending.json`：

```json
{"task_id":"...","artifact_id":"...","to_version":"v2","md5":"...",
 "sha256":"...","rollback_path":"/opt/.../manage-agent.rollback",
 "rollback_md5":"...","replaced_at":1700000000,"state":"pending"}
```

- **安装目录的可写窗口**：若 `/opt/manage-agent` 被 `chattr +i` 写保护（历史上旧 gateway 模式会加锁，
  当前仅当外部仍保留保护时命中），而回滚点、`upgrade-pending.json`、审计流水都要写进这个目录。
  所以 `selfupdate.Swapper`、`selfupdate.Journal.Append`、`upgrade.SavePending/RemovePending`、
  `config.Applier.persist`（配置落盘也在安装目录）的写入都走 `protect.WithWriteWindow`：**门锁着才开窗**（`lsattr -d` 判定带 `i` 才
  `chattr -i` → 写 → `chattr +i` 恢复），普通目录上是纯 no-op —— 这也避免了无条件 `+i`
  把 HTTP 模式下本就可写的安装目录意外锁上。
- **替换路径上的失败当场恢复**：rename 失败、替换后摘要复核不符 →
  立即用回滚点覆盖回当前版本并复核摘要，节点不停留在中间状态；
  回执 `replace_failed`（含 rolled back 说明）。
- **下次启动对账**（`cmd/manage-agent` 启动路径 `reconcileLegacyUpgrades`，另任务通道在首次 Execute、HTTP 通道在 ops 轮询启动时也会兜一次）：
  - 当前二进制 == pending 目标 → 新版本已成功运行，确认升级，清除 pending；
  - 当前二进制 == 回滚点 → 升级没有留存，标记 `rolled_back`；
  - 当前二进制不可读 → 自动恢复回滚点；
  - 其他（外部改动）→ 只记审计，不与人工操作对抗。
- **幂等**：当前二进制摘要等于任务目标 → 回执 `already_latest`
  （任务通道）/ `already_latest: true`（HTTP 通道），不重复替换。

## 5. 审计事件流水

两条通道共用 JSONL 流水 `<state_dir>/upgrade-events.jsonl`
（`selfupdate.Journal`，事件名与 selfupdate 通道一致：`replaced` /
`rolled_back` / `succeeded` / `verify_failed` 等），供运维回溯每次
升级的替换、回滚与确认。

## 6. 与 self-update 通道的边界

`internal/selfupdate`（清单驱动的自助升级）已有完整的 ed25519 + 回滚 +
崩溃循环熔断实现；本 issue 只把任务/运维两条**控制面驱动**的旧通道拉齐
到同一规格，不复制 self-update 的清单与熔断逻辑，而是直接复用其
`Keyring / KeyringStore / Swapper / VerifySHA256File / Journal` 原语。

## 7. 已知差距

- ~~任务通道的启动期对账由「首次升级任务」或 HTTP 通道的 ops 循环触发~~ **已补齐**：
  `cmd/manage-agent/reconcile.go` 的 `reconcileLegacyUpgrades` 在进程启动早期
  （配置加载后、任何对外服务之前）对账两条通道的状态目录 —— 任务通道
  （二进制同目录）与 HTTP 运维通道（`<data_dir>/upgrade`）。回滚发生时立即
  退出让 supervisor 用恢复后的旧版本重新拉起；pending 在退出前已标记
  `rolled_back`，因此不会出现「每次启动都回滚一次」的循环。对账失败只记
  日志、不挡启动（状态文件损坏时不阻塞 agent）。
- 任务通道当前无版本号比较（以 md5 为幂等键），版本语义由控制面保证。
