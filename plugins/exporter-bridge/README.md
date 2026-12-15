# exporter-bridge 插件（通用 Prometheus exporter 桥接底座，manage-agent#97）

把「本机 HTTP `/metrics`（Prometheus 文本）」或「probe 端点」转成 manage-agent
遥测：一个通用插件 + 配置条目接入任意开源 exporter。新增 exporter = 新增一个
`conf/<name>.yml` 实例文件（+可选随包二进制），不改桥接代码。

- **#96** node_exporter（首实例）：`conf/node_exporter.yml`
- **#98** blackbox_exporter（拨测）：`conf/blackbox_exporter.yml`
- **#99** nvidia_gpu_exporter（GPU）：`conf/nvidia_gpu_exporter.yml`
- **#100** ipmi_exporter（BMC 带外）：`conf/ipmi_exporter.yml`
- **#101** process-exporter（进程组）：`conf/process_exporter.yml`

数据面走 `plugins/sdk` 既有 `PushMetricsDataBatch`（data_type=1 metrics 通道，
控制面零改动）；周期汇总推送，每条 MetricsData 的 `TsNs` = 抓取时刻。

## 模块结构

```
plugins/exporter-bridge/
├── main.go               # 插件入口（加载 app.conf.yml + conf/*.yml，信号优雅停机）
├── worker.go             # 汇总推送 worker（缓冲 + PushMetricsDataBatch）
├── app.conf.yml          # 应用与桥接全局参数（concurrency/timeout/退避/上限）
├── exporter_bridge.yml   # agent 侧 plugin-conf 注册（enable: false 默认关）
├── conf/                 # 逐 exporter 实例配置（一文件一实例）
├── build.sh              # 构建脚本（kernel-monitor 同形态）
├── logger/               # 日志（与 kernel-monitor 同构，插件各自携带）
├── bridge/               # 桥接库（插件 main 与单测复用）
│   ├── config.go         #   配置类型/加载/缺省/纯配置校验（UnsupportedReason）
│   ├── loopback.go       #   回环安全：endpoint URL 校验 + exec args 监听校验
│   ├── scrape.go         #   抓取客户端（有界 body 读取，超限报错）
│   ├── parse.go          #   expfmt 文本解析（histogram/summary 不展开、计数）
│   ├── policy.go         #   metric_allow/deny、label_deny、max_series 截断
│   ├── registry.go       #   跨 exporter 重名冲突检测（同名+同标签 → 拒绝）
│   ├── requirements.go   #   能力探测（file/command/glob，any_of）
│   ├── supervisor.go     #   子进程管理（健康/崩溃指数退避/SIGTERM/回收）
│   ├── runtime.go        #   调度（scrape/probe 循环）+ 自观测 + 冲突处置
│   ├── buffer.go         #   有界待推缓冲（超限丢最旧）
│   └── selfmetrics.go    #   自观测指标名
└── testdata/helper/      # 测试用最小 exporter 子进程替身（测试内 go build）
```

## 开关矩阵（双层默认关，显式开）

| 层 | 开关 | 默认 | 关闭语义 |
| --- | --- | --- | --- |
| agent 侧 | `exporter_bridge.yml` 的 `enable` | `false` | agent 不拉起插件进程 |
| 实例侧 | `conf/*.yml` 的 `exporter.enabled` | `false`（全部） | 不建子进程、不抓取、零序列 |

关闭态零开销由测试红绿可判（`TestRuntimeDisabledZeroActivity`：进程计数、
stub 命中数、缓冲序列数全 0）。运行态 = 插件 enable + 实例 enabled 双开。

## 实例形态与能力探测（unsupported 语义）

每个实例可选配能力探测 `requires`（any_of）：**启动时检查一次，不满足 →
结构化 unsupported**（原因码 `capability_missing` + 细节；零子进程零抓取，
不影响其他实例，自观测序列 `exporter_bridge.exporter_unsupported` 可见）。
设备热插拔由运维重启插件生效。

| 实例 | 能力探测 | 不满足时 | 备注 |
| --- | --- | --- | --- |
| node_exporter | 无 | —（通用硬件） | `--collector.disable-defaults` + 13 个白名单 collector（#96 D2：timex/cpufreq/softnet/softirqs/bonding/ethtool/filefd/entropy/tainted/processes/stat/zoneinfo/meminfo_numa）；`--runtime.gomaxprocs=1`、`--web.disable-exporter-metrics` |
| blackbox_exporter | 无（module 运行时决定成败） | — | `probes` 默认空 = 不拨测；D2 默认 module 集 DNS/TCP/ICMP/HTTP；**ICMP** 需 `CAP_NET_RAW` 或 `net.ipv4.ping_group_range`（D3：缺失时该 module 拨测显式失败 probe_success=0，不静默）；目标数上限 256 |
| nvidia_gpu_exporter | `/proc/driver/nvidia`（file）**或** `nvidia-smi`（command） | unsupported | D2 默认 nvml 后端；不可用时显式追加 `--collect.backend=exec` 回落 nvidia-smi |
| ipmi_exporter | `/dev/ipmi*`（glob） | unsupported | D1：随包 ipmi_exporter + 主机需 FreeIPMI 工具（`--freeipmi.path`）；本地采集需 root，权限不足进 scrape_error 可诊断 |
| process_exporter | `require_groups` + `groups` 非空 | unsupported（`groups_empty`） | D1：分组必须显式配置，默认空不启用，避免动态 comm label 爆炸；需同时提供 `-config.path` 分组文件 |

其他 unsupported 原因码（配置/运行期，均有界枚举、进日志与自观测）：
`config_invalid` / `endpoint_not_loopback` / `listen_not_loopback` /
`listen_unverifiable` / `listen_port_mismatch` / `bad_metric_filter` /
`bad_probe_config` / `exec_start_failed`（二进制缺失，**永久失败不重试不空转**）/
`source_unready`（子进程长期不健康，停管）/ `duplicate_series`（重名冲突）。

## 安全纪律

- **仅回环**：endpoint 必须是 `127.0.0.0/8`、`::1`、`localhost`（不解析其他
  hostname）；exec 型强制从 args 解析 `--web.listen-address` /
  `-web.listen-address`（kingpin 双横线形态、`=VALUE` 与空格分隔都识别）：
  任一值非回环（`:port` 全接口、`0.0.0.0`、网卡 IP、其他 hostname）→ 拒绝；
  **完全未声明 → fail-closed 拒绝**（上游默认绑定多为 `:port` 全接口）。
  覆盖面如实注明：黑名单式校验只看 args——`--config.file` 等文件内部的
  其他监听项看不到，因此 blackbox 的 modules 文件等内容也必须只配回环。
- **有界资源**：响应体上限 10 MiB（超限报错不无界吞内存）；`max_series`
  硬上限（缺省 2000，超限截断 + `scrape_dropped_total` 计数，不静默）；
  histogram/summary 不展开 bucket/quantile（`scrape_skipped_total{kind}` 计数）；
  `label_deny`/`metric_allow/deny` 控基数；probe 目标数上限 256。
- **重名冲突**：跨 exporter 同名+同标签集 → 首轮抓取（启动期）即拒绝后到方
  （`duplicate_series`，Start 返回聚合错误）；同名不同标签集允许共存
  （D3 命名：保留上游原名，冲突才拒绝，不做自动前缀）。
- **子进程**：崩溃指数退避重启（1s 翻倍至 30s 上限，成功后重置）；SIGTERM
  → 宽限（5s）→ SIGKILL；agent 退出 context 取消传导，子进程全部回收
  （测试断言无残留）。GOMAXPROCS=1 约定写进实例 args。

## 打包口径

- exporter 二进制**按需随包**（#97 D2：可选组件/离线包，默认先带
  node_exporter），放置路径 = 各实例 yml 的 `exec.path`（缺省
  `/opt/manage-agent/plugins/exporter_bridge/bin/`）；版本锁定 + sha256/SBOM。
- 二进制缺失 → `exec_start_failed` 结构化 unsupported：插件不空转不崩溃，
  其余实例照常。
- build.sh 产物：`bin/plugins/exporter_bridge/{exporter_bridge,app.conf.yml,
  conf/*.yml}` + `bin/plugin-conf/exporter_bridge.yml`；实例二进制由打包
  编排按需放入 `bin/`（打包接入由编排者后续处理，本模块只交付代码与 yml）。

## 自观测指标（标签有界：exporter/kind/reason/target/module）

`exporter_bridge.exporter_up` / `exporter_bridge.exporter_unsupported{reason}` /
`exporter_bridge.scrape_duration_seconds` / `exporter_bridge.scrape_success` /
`exporter_bridge.scrape_error` / `exporter_bridge.scrape_series` /
`exporter_bridge.scrape_dropped_total` / `exporter_bridge.scrape_skipped_total{kind}` /
`exporter_bridge.probe_scrape_success` / `exporter_bridge.probe_scrape_duration_seconds` /
`exporter_bridge.probe_error`。disabled 实例不产生任何自观测序列。

## 测试（`GOWORK=off && go test ./...`，44 例全绿，-race 干净）

覆盖：开关关闭零子进程零抓取零序列；endpoint 真实 Prometheus 文本样本的
名/值/标签与 allow/deny/label_deny/max_series/histogram 跳过；exec 模式
（测试内 `go build` testdata/helper 再 exec）启动/健康/kill 崩溃重启/SIGTERM
优雅退出回收/无残留；endpoint 非回环与 exec `0.0.0.0`/缺 flag/端口不一致拒绝；
重名冲突启动期报错；probe 调度（stub `/probe`，短 interval 验证周期）；
能力探测缺失/满足；二进制缺失不空转；缓冲溢出丢最旧；随包 conf/*.yml 五实例
形态断言。

## 与 issue 的映射

- **#97**（底座）：bridge/ 库 + 通用插件 main/worker + app.conf.yml +
  exporter_bridge.yml + 全部 bridge 测试。
- **#96**（node_exporter）：conf/node_exporter.yml（首实例，D1/D2/D5 采纳）。
- **#98**（blackbox）：conf/blackbox_exporter.yml（D1 本地 yml、D2 DNS/TCP/
  ICMP/HTTP、D3 ICMP 权限文档说明）。
- **#99**（nvidia_gpu）：conf/nvidia_gpu_exporter.yml（D1 选型、D2 nvml→exec
  回落、能力探测 unsupported）。
- **#100**（ipmi）：conf/ipmi_exporter.yml（D1 FreeIPMI 依赖、D2 本地 collector
  先行、能力探测 unsupported）。
- **#101**（process-exporter）：conf/process_exporter.yml（D1 分组显式配置、
  默认空 unsupported；与 topk 分工见 yml 注释）。
