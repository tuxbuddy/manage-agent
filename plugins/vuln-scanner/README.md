# vuln-scanner 漏洞深扫插件（manage-agent#123，TuxBuddy#32 分期 4）

对**显式声明**的扫描根执行 [trivy](https://github.com/aquasecurity/trivy) fs
扫描（语言依赖清单：go.sum / package-lock.json / requirements.txt / poetry.lock），
发现按 **data_type=44** 经 SDK 通道推控制面，由 manage-service 的 vuln 域按
agent 对账入库（`source=plugin-trivy`）。宿主系统包（rpm/deb）走控制面的包清单
扫描（manage-service#112），本插件补依赖面——两者在同一个漏洞管理页展示。

## 决策定案（#123 D1/D2/D3）

- **D1 控制面匹配**：插件只报发现，不内嵌漏洞库做本地对账——复用控制面
  findings 面与「最新批次对账」语义（缺失即 resolved）；trivy DB 只在节点侧
  供扫描器使用，不分发到控制面。
- **D2 trivy**：SBOM/镜像/fs 三态 + 离线 DB 模式成熟；固定版本随包分发
  （`scripts/fetch-trivy.sh`，上游 checksums.txt 核对）。
- **D3 显式扫描根**：`scan_roots` 配置声明（绝对路径），不做自动全盘发现。

## 双层开关（默认关，照 #79 PSI 门控）

| 层 | 字段 | 缺省 | 关闭语义 |
| --- | --- | --- | --- |
| 清单 | `enable` | false | agent 不拉起插件 |
| 配置 | `vuln_scanner.enabled` | false | 拉起后不执行扫描、不外呼漏洞库 |

trivy 二进制缺席（fetch 未执行）→ 结构化 unsupported 退出，不伪造扫描。

## 配置（清单顶层 `vuln_scanner:` 段）

| 字段 | 缺省 | 说明 |
| --- | --- | --- |
| `scan_roots` | [] | 扫描根绝对路径列表（每根含语言依赖清单文件） |
| `trivy_path` | `/opt/manage-agent/plugins/vuln_scanner/trivy` | trivy 二进制路径 |
| `cache_dir` | `/opt/manage-agent/plugins/vuln_scanner/cache` | 漏洞库缓存目录 |
| `db_refresh_hours` | 24 | 库刷新周期；到期先 `trivy image --download-db-only`（需外网），失败用旧库继续 |
| `timeout_sec` | 600 | 单根扫描超时 |
| `max_findings_per_scan` | 2000 | 单根发现上限（与控制面解码上限一致），触顶截断标注 |

## 数据通路

```
trivy fs --format json <root>
  → 解析发现（id/pkg/installed/fixed/severity）
  → zlib(proto PluginData{Name, DataType:44, Data:[batch json]})
  → sdk.Push（≤200KiB/帧，超限对半分；任一帧失败即停——
    控制面按「最新完整批次」对账，半批会让旧发现被误判 resolved）
  → 控制面 plugin-data → typed 分流 → vuln 域 IngestPluginFindings
```

## 控制面配套

- `data_type=44` 解码（`plugindata/typed.go`，插件名必须 `vuln-scanner`，
  批次上限 2000）；发现入库 `vulnerability_findings`（source=plugin-trivy），
  与 OSV/OCSA 源共用对账与漏洞管理页。

## 打包

- `build.sh`：构建 vuln_scanner 本体 + 清单落位（**不清理插件目录**——trivy
  与库缓存在同目录）。
- `scripts/fetch-trivy.sh`：抓取锁定版本 trivy（v0.77.0）并核对上游
  checksums.txt，落位 `bin/plugins/vuln_scanner/trivy`。
