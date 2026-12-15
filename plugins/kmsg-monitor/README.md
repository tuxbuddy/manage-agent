# kmsg-monitor 插件（内核日志规则监测）

按预置/可配置规则有界扫描 `/dev/kmsg`，命中内核错误模式产出问题事件
（对齐 node-problem-detector `SystemLogMonitor` 的思路，面向没有 eBPF
探针覆盖的内核错误面）。插件独立进程、独立启停（manage-agent#89 D1），
运行时配置见 `app.conf.yml`，插件清单见 `kmsg_monitor.yml`，指标字典见
仓库 `docs/metrics-help.csv`（`group_name=kmsg_monitor`，测试双向对账）。

## 开关表

| 配置节 | 开关 / 间隔 | 默认 | 说明 |
| --- | --- | --- | --- |
| `kmsg_rules` | `enabled` | `false` | **总开关，默认关**：未开启不打开 `/dev/kmsg`、不起扫描循环，零开销零序列 |
| `kmsg_rules.interval` | 扫描间隔（秒） | `10` | 仅 `enabled=true` 时生效 |
| `kmsg_rules.lookback` | 回溯窗口（秒） | `600` | `/proc/uptime` 同源时钟换算 cutoff；重复命中靠冷却去重 |
| `kmsg_rules.cooldown` | 每规则冷却（秒） | `300` | 每规则每窗口只发第一条命中，其余计入 `rule_suppressed_total` |
| `kmsg_rules.max_events` | 单轮事件上限 | `16` | 溢出计入 `round_overflow_total`（日志风暴限速保护） |
| `kmsg_rules.max_records` / `max_bytes` | 单轮扫描上限 | `65536` / `8MiB` | 触顶 `scan_truncated=1`，计数按下界如实标注 |
| `kmsg_rules.rules` | 规则集 overrides | 内置默认集 | **非空即整体替换内置集**；坏正则逐条结构化报错不打断其余 |

## 预置规则集（D3：内核 fatal 类优先）

| 规则 | 模式（Go 正则，区分大小写） | 严重度 |
| --- | --- | --- |
| `kernel_bug` | `kernel BUG` | critical |
| `kernel_oops` | `Oops\|BUG: unable to handle` | critical |
| `ext4_fs_error` | `EXT4-fs error` | critical |
| `xfs_fs_error` | `XFS \([^)]*\): .*(Internal error\|metadata I/O error\|xfs_log_force: error\|force_shutdown\|Corrupting\|corruption)` | critical |
| `readonly_fs` | `Read-only file system\|Remounting filesystem read-only` | critical |
| `pcie_aer` | `AER: \|PCIe Bus Error` | warn |
| `mce` | `mce: \[Hardware Error\]\|Machine check events logged\|Machine Check Exception` | critical |
| `rcu_stall` | `rcu.*stall` | warn |
| `netdev_watchdog` | `NETDEV WATCHDOG` | warn |

## 与既有事件源的边界（不重复上报）

排除名单先行（命中排除的行不进规则匹配），逐条注明归属：

- **块层 I/O error**（`blk_update_request: I/O error` / `Buffer I/O error` /
  `end_request: I/O error`）→ disk-health #44 的 kmsg 兜底已覆盖
  （`blockio.error` 证据 + `disk_health.kmsg_io_errors` 指标）；
- **hung task**（`INFO: task … blocked for more than …`）与
  **soft lockup**（`BUG: soft lockup`）→ ebpf-sensor #73 探针已覆盖
  （探针有精确进程/CPU 上下文，日志行只是旁证）；
- **OOM**（`Out of memory` / `invoked oom-killer`）→ ebpf-sensor OOM 探针
  已覆盖（`memory.oom`）。

共享 kmsg 读取器：`plugins/sdk/kmsg`（裸 syscall `O_NONBLOCK` + 有界
lookback/条数/字节纪律；不能走 `os.File.Read` 的 Go poller 坑位说明见包
注释）——disk-health 与本插件共用同一实现。

## 事件出口边界（D2，如实声明）

- 事件 kind 定义为 `kernel.log_pattern`（本地定义），但该 kind **尚未**
  走 bpf-event/v1 共享命名表四文件同步（`internal/bpfevent` EventKinds 与
  控制面 ingest 白名单均未在册——直接上送会被 `unknown_kind` 校验拒绝）。
  因此事件面为**本地记录 + 结构化日志**（`event kind=kernel.log_pattern
  rule=… severity=… observed_at=… text=…`），不伪造已接通的契约通道。
- 命中/抑制/溢出/覆盖度经 **SDK 指标通道（已接通）** 上报
  （`kmsg_monitor.rule_hits_total` 等九项，字典在册、漂移门对账）。
- kind 契约面接线路径：按 #19 四文件流程在 `internal/bpfevent` EventKinds
  + 共享向量 + 控制面 ingest 白名单同步登记 `kernel.log_pattern` 后，事件
  才可切到 data_type=42 契约通道（届时本地日志面保留）。

## 不可读与截断口径

- `/dev/kmsg` 打不开（容器/权限/`dmesg_restrict`）：每轮产出结构化
  unsupported（`kmsg_monitor.scan_unsupported=1` + `scan_error` 文本原因，
  镜像 `os_monitor.collector.error` 口径）；连续 3 轮不可读后**挂起扫描**
  （不再打开设备、零工作，不空转），重启进程才会重试。
- 记录/字节上限触顶：`scan_truncated=1`，计数按下界如实标注（绝不假装
  完整计数）；追平前的读错误同样按截断呈现并记日志。
- `/proc/uptime` 不可读：窗口退化为全缓冲计数（上限兜底）并记日志，
  事件 `observed_at` 折算退化为当前墙钟。
