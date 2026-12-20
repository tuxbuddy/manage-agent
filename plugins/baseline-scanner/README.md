# baseline-scanner — 安全基线扫描插件（TuxBuddy#35 一期，manage-agent#126）

按 **D1 决策双引擎探测**执行主机安全基线核查：**oscap+SSG 优先**（RHEL 系
主场，OpenCloudOS 9 官方仓提供 openscap+scap-security-guide），**Lynis 兜底**
（纯 shell 零依赖，锁版本捆绑）。只报不合规项（fail/warning/suggestion），
按 **data_type=45** 经 SDK 通道推控制面，由 manage-service 的 baseline 域
按 agent 对账入库（`source=plugin-baseline`）。

## 决策定案（#126 / epic TuxBuddy#35 D1）

- **D1 双引擎**：auto = oscap+SSG 优先、Lynis 兜底；`engine: oscap|lynis`
  显式钉死（探测失败 → 结构化 unsupported，**不静默换引擎**）。引擎实测
  探测照 ebpf-sensor 原则：二进制存在 + datastream 可读才算可用。
- **控制面对账**：插件只报发现，不内嵌基线库做本地判定；复用 findings 面
  与「最新完整批次对账」语义（缺席即 resolved）。发现字段
  `baseline_id/title/severity/engine/remediation/category`。
- **data_type=45**：控制面白名单新号（44 已被 vuln-scanner 占用）。
  **插件名 `baseline-scanner`** 与控制面校验逐字一致（勿改——vuln-scanner
  的 `vuln_scanner`/`vuln-scanner` 拼写分裂是存量教训）。

## 双层开关（默认关，照 #79 PSI 门控）

| 层 | 字段 | 缺省 | 关闭语义 |
| --- | --- | --- | --- |
| 清单 | `enable` | false | agent 不拉起插件 |
| 配置 | `baseline_scanner.enabled` | false | 拉起后不执行扫描引擎、不推送 |

双引擎都缺席（无 oscap/SSG 且无捆绑 Lynis）→ 结构化 unsupported exit 1，
不伪造扫描。

## 配置（清单顶层 `baseline_scanner:` 段）

| 字段 | 缺省 | 说明 |
| --- | --- | --- |
| `engine` | `auto` | `auto`/`oscap`/`lynis`（显式钉死不回落） |
| `scan_profiles` | [] | oscap profile 候选（按序试跑）；空 = 内置 CIS 序列（cis / cis_level1_server / common） |
| `oscap_path` | `/usr/bin/oscap` | 发行版包 openscap-scanner 提供 |
| `ssg_datastream` | "" | 显式 datastream 路径；空 = 按 /etc/os-release 自动映射 + glob 兜底（opencloudos/openeuler 等非标准命名） |
| `lynis_path` | `/opt/manage-agent/plugins/baseline_scanner/lynis/lynis` | fetch-lynis.sh 锁版本捆绑落位 |
| `cache_dir` | `/opt/manage-agent/plugins/baseline_scanner/cache` | oscap results XML / lynis report 落位 |
| `timeout_sec` | 1800 | 单引擎一轮超时（oscap 全量 CIS 可达 10-30 分钟） |
| `max_findings_per_scan` | 1000 | 单轮发现上限（与控制面解码上限一致），触顶截断标注 |

## 数据通路

```
oscap xccdf eval --profile <cis> --results <cache>/oscap-results.xml <ds>
  → token 流解析 rule-result（只取 result=fail，title/severity 从 Rule 定义补齐）
lynis audit system --quick --report-file <cache>/lynis-report.dat
  → 解析 warning[]（→HIGH）/ suggestion[]（→MEDIUM），测试编号前缀为 category
  → json Marshal（BaselineFinding 数组）
  → zlib(proto PluginData{Name, DataType:45, Attr:{engine}, Data:[batch json]})
  → sdk.Push（≤200KiB/帧，超限对半分；任一帧失败即停——
    控制面按「最新完整批次」对账，半批会让旧发现被误判 resolved；
    扫描全过也推一帧空批次 []，attr.engine 圈定清空范围）
  → 控制面 plugin-data → typed 分流 → baseline 域 IngestPluginFindings
```

## 多发行版口径（epic D1/D2/D3 + 2026-12-20 容器实跑校准）

- datastream 探测：os-release ID+主版本映射候选（全名+短名：Rocky 实测只发
  `ssg-rl9-ds.xml`，almalinux→al 同理）+ 文件名含 id 的 glob 兜底 + rhel
  主版本兜底。**用错 content 会 CPE 不匹配 → 全部 notapplicable**（实测
  验证），短名候选是正确性关键。
- SSG 内容包只在 RHEL 系官方仓存在（noble/bookworm/trixie 均无
  scap-security-guide，已核 packages.ubuntu.com / packages.debian.org）：
  Ubuntu 24.04（openscap-scanner 在而 content 缺）与 Debian 12/13 走 Lynis
  兜底；探测原则实测不猜——二进制**和** datastream 都在场才算可用
  （Ubuntu 形态已验证正确拒绝）。
- profile 候选对齐 SSG 0.1.83 新命名（cis → cis_server_l1 →
  cis_level1_server → common）；缺 profile 实测文案 "No profile matching
  suffix …"；oscap 退出码 2 = 有规则失败项 = 正常完成。
- CentOS 7/RHEL 7（kernel 3.10 EOL）：无/过老 SSG → Lynis 兜底（D3：只保
  基线 + auditd，不承诺运行时检测）。
- 运行时检测（Falco/auditd 三档）属二期 `security-sensor`，本插件不含。

### 容器实跑记录（2026-12-20，fake agent 收帧验证）

| 场景 | 结果 |
| --- | --- |
| Rocky 9（openscap 1.3.16 + SSG 0.1.83） | 全链路：探测 ssg-rl9 content → CIS eval → 5 条 fail 全收（ID 裁剪/title/severity=MEDIUM/rationale 建议），1 帧，data_type=45 |
| CentOS 7（amd64 模拟） | oscap 探测失败 → Lynis 3.1.7 兜底，35 条（warning→HIGH / suggestion→MEDIUM），report.dat 真机字段序已校准 |
| Debian 12 | 双引擎缺席 → 结构化 unsupported exit 1，零外呼零帧 |
| Ubuntu 24.04 | openscap-scanner 在而 SSG 缺 → 探测正确拒绝 → unsupported（Lynis 捆绑在包内即兜底） |

## 打包

- `build.sh`：构建 baseline_scanner 本体 + 清单落位（**不清理插件目录**——
  Lynis 捆绑与缓存同目录）。
- `scripts/fetch-lynis.sh`（仓级）：抓取锁定版本 Lynis（3.1.7，纯 shell）
  并核对 pin 时记录的官方 tarball SHA256，解包落位
  `bin/plugins/baseline_scanner/lynis/`。上游无 checksums.txt，哈希钉在
  脚本内；GPLv3，NOTICE 带声明。

## 控制面配套

- `data_type=45` 解码（manage-service `plugindata/typed.go`，插件名必须
  `baseline-scanner`，批次上限 1000）；发现入库 `baseline_findings`
  （source=plugin-baseline），按「最新完整批次」+ 引擎范围对账：空批次 +
  `attr.engine` = 该引擎全量清白（resolved），无引擎归属的空载荷保守跳过。
  「立即扫描」= 控制面 ops `plugin_action
  {plugin: baseline-scanner, action: run, timeout_sec: 7200}`。
