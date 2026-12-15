# kernel-monitor 插件（内核压力与网络深度采集面）

纯 procfs / cgroupfs / sysfs / rtnetlink 只读采集（零 eBPF），推送到 manage-agent
指标管道。配置见 `app.conf.yml`，指标字典见仓库 `docs/metrics-help.csv`
（`group_name=kernel_monitor`，测试双向对账）。

## 采集开关表

| 配置节 | 开关 / 间隔 | 默认 | 说明 |
| --- | --- | --- | --- |
| `kernel.vmstat` | `interval` | `10` | `/proc/vmstat` 默认白名单 25 字段 |
| `kernel.buddyinfo` | `interval` | `30` | `/proc/buddyinfo` 空闲块 |
| `kernel.memory_events` | `interval` | `30` | 根 cgroup `memory.events`（宿主行） |
| `net.sockstat` | `interval` | `10` | `/proc/net/sockstat` |
| `net.netstat` | `interval` | `30` | `/proc/net/netstat` Tcp/TcpExt |
| `net.tcp_memory` | `interval` | `10` | sockstat TCP mem × `tcp_mem` 高水位 |
| `io` | `interval` / `top_k` / `max_groups` | `30` / `16` / `512` | cgroup io.max / io.stat / io.cost（#72） |
| `pressure` | `enabled` + `interval` | `false` / `10` | PSI `some/full`（#79，+15 序列/节点；默认关） |
| `timex` | `enabled` + `interval` | `false` / `10` | adjtimex(2) 时钟状态 7 序列（#87，默认关） |
| `cpufreq` | `enabled` + `interval` | `false` / `10` | CPU 调频 cur/max/governor（#91，CPU 数 × 2~3 序列；默认关） |
| `host_basics` | `enabled` + `interval` | `false` / `10` | FD/熵池/taint/进程计数/pid 上限 9 序列（#93，默认关） |
| `numa` | `enabled` + `interval` | `false` / `10` | node meminfo 16 字段 + zoneinfo 水位 11 字段（#94，node×zone 放大；默认关） |
| `softnet` | `enabled` + `interval` | `false` / `10` | softnet_stat 六列 + softirqs 向量计数（#90，CPU 数 × 16；默认关） |
| `delayacct` | `enabled` + `interval` / `max_tasks` | `false` / `15` / `2048` | taskstats 延时核算 8 资源（#86，(1+容器数) × 8；默认关） |
| `container_attribution` | `enabled` + `top_k` / `max_groups` / `max_depth` | `false` / `16` / `512` / `8` | 逐容器行（#82，复用 #69 归属引擎；默认关） |
| `net.conntrack` | `enabled` + `interval` | `false` / `10` | nf_conntrack 占用/容量（#85，默认关） |
| `net.qdisc` | `enabled` + `interval` | `false` / `10` | 根 qdisc 统计（#85，rtnetlink，默认关） |
| `net.hw_drop` | `enabled` + `interval` | `false` / `10` | 网卡硬件丢包（#85，默认关） |
| `net.rdma_link` | `enabled` + `interval` | `false` / `10` | RDMA 逐端口计数（#85，默认关） |
| `net.netdev_link` | `enabled` + `interval` | `false` / `10` | 链路协商 speed/duplex/carrier/mtu + bond 拓扑（#92，接口数 × ~6 + bond × 4；默认关） |

默认关项的纪律：未开启不注册任务、**零读文件、零序列**；开启后接口缺失
（sysctl/sysfs/rtnetlink 不可用）返回结构化 `unsupported` 错误进采集器自观测
（`kernel_monitor.collector.success=0` + `error` 文本），不伪造 0，也不影响其他
采集器与宿主行。

## #82 容器归属（容器行）

- `container_attribution.enabled=true` 时，`memory_events` / `vmstat` /
  `netstat` / `sockstat` / `tcp_memory` 在宿主行之外增容器行（指标名插
  `container` 段，如 `kernel_monitor.container.memory_events.oom_kill`）；
  `pressure.enabled=true` 时 `pressure` 同批输出容器 PSI 行。
- 标签逐字对齐 os-monitor #69 共享归属引擎（`plugins/sdk/containerattr`）：
  `container_id`，可归属时附 `pod_uid` / `container_qos` / `container_runtime`；
  `container_name/hostname/namespace` 需 CRI 元数据，cgroup 路径不伪造。
- 数据源：`memory.events` / `*.pressure` 取容器 cgroup v2 目录（v1 缺席不伪造）；
  `vmstat` 取容器 `memory.stat` 白名单映射（缺字段缺席）；网络三面取逐容器
  netns `/proc/<pid>/net/{netstat,sockstat}`；容器退出/发现失败只停容器行，
  宿主行照常。每 collector 最多 `top_k` 个容器（按 cgroup 相对路径稳定排序）。
- 容器 `tcp_memory` 的 `limit_pages`/`usage_percent` 沿用宿主 `tcp_mem` 高水位
  作参考（进程外无法读取 per-netns sysctl），help 已写明。

## #85 网络设备深度补面

- `net.conntrack`：`kernel_monitor.conntrack.entry_count|entry_max`（只导出原值，
  饱和度交给 PromQL；`nf_conntrack_count|max` 缺失 → unsupported）。
- `net.qdisc`：根 qdisc（`parent == TC_H_ROOT`，跳过 `noqueue`）的
  `bytes_total/packets_total/drops_total/requeues_total/overlimits_total/
  current_queue_length/backlog`，标签 `device/kind`。Linux 无 qdisc 统计
  sysfs，数据源为 rtnetlink `RTM_GETQDISC` dump（与 `tc` 同源，无 iproute2
  依赖）；非 Linux 显式 unsupported。
- `net.hw_drop`：`kernel_monitor.netdev_hw.rx_dropped_total`，标签 `device/
  driver`（仅带 `device/driver` 的真实网卡，跳过 lo 与 veth 等虚拟接口）。
  `rx_missed_errors` > 0 优先，否则回退 `rx_dropped` 作为近似口径（无 eBPF
  无法剥离软件丢包分量，可能高估；help 已写明）。
- `net.rdma_link`：`kernel_monitor.rdma_link.<counter>`（`counters/` 原名透传），
  标签 `device/nodeguid/index/num_ports/port`；无 RDMA 设备/可读计数 → unsupported。

## #87 时间同步状态（timex）

- `timex.enabled=true` 时调 `adjtimex(2)`（modes=0 纯读，无外部命令），输出
  `kernel_monitor.timex.{offset_seconds, frequency_ppm, maxerror_seconds,
  esterror_seconds, sync_status, tick_seconds, jitter_seconds}`，宿主级无标签。
- 口径：`offset=0` 不代表已同步——同步状态只看 `sync_status`（STA_UNSYNC 位）；
  节点时钟漂移会连带影响 agent 所有 `observed_at` 时间戳，时间类问题先看本指标。
  `freq` 定点（ppm×65536）与 `offset/jitter` 的 STA_NANO µs/ns 双口径换算在
  字典 help 写明；jitter 未启用 PPS 内核消费者时为 0（内核原值，非伪造）。
- adjtimex 失败（容器缺 SYS_TIME/内核不支持）→ 结构化 unsupported 进自观测。
- 非 Linux 平台显式 unsupported（x/sys 仅 Linux 提供 Adjtimex 封装）。

## #91 CPU 调频状态（cpufreq）

- `cpufreq.enabled=true` 时读 `/sys/devices/system/cpu/cpu*/cpufreq/`，输出
  `kernel_monitor.cpufreq.{scaling_frequency_hz, scaling_frequency_max_hz,
  scaling_governor}`，标签 `cpu`（有界 = CPU 数）。
- 口径：sysfs 频率值为 kHz，指标换算为 Hz（×1000，node_exporter cpufreq 同
  口径）；`scaling_governor` 为文本值指标。与 hwmon 温度（disk-health 面的
  #58）拼「温度 → 降频」证据链。
- 离线 CPU 缺 cpufreq 目录 → 跳过不伪造 0；VM/容器/无调频驱动（整体无
  cpu*/cpufreq）→ 结构化 unsupported。

## #93 宿主基础计数（host_basics）

- `host_basics.enabled=true` 时读取 procfs/sysctl 小文件，输出 9 条宿主级
  序列：`kernel_monitor.host_basics.{files_allocated, files_max,
  entropy_avail_bits, entropy_pool_size_bits, tainted, procs_running,
  procs_blocked, forks_total, pid_max}`。
- 口径：`files_allocated` 取 `file-nr` 第 1 列，`files_max` 优先 `file-max`
  （不可读时回落 `file-nr` 第 3 列）；`forks_total` = `/proc/stat` 的
  `processes` 行（rate() 即 fork 速率）；`tainted` 位掩码原值（0=干净）。
  os-monitor `cpu_load`（loadavg 前 3 字段）保持不动，procs running/blocked
  落本 collector（向后兼容）。
- 缺文件（老内核/容器/受限环境）→ 逐项缺席不伪造 0；全部缺席 → 结构化
  unsupported。

## #94 NUMA 内存面（numa）

- `numa.enabled=true` 时读 `/sys/devices/system/node/node*/meminfo`（白名单
  16 字段）与 `/proc/zoneinfo`（白名单 11 字段：pages_free/min/low/high/
  managed/spanned/present/pgscan_*/pgsteal_*），输出
  `kernel_monitor.numa.meminfo.<Field>`（标签 node）与
  `kernel_monitor.zoneinfo.<field>`（标签 node/zone，zone 为有界枚举）。
- 口径：与 buddyinfo（#70）对齐 node/zone 标签；meminfo 单位 kB 不换算
  （vmstat 同纪律）；NUMA 节点间内存不均、zone 水位告急（kswapd 抖动）会被
  全局 meminfo/vmstat 平均值掩盖，本面按节点/zone 拆开。
- 兼容：meminfo 行形态兼容现代 `Node 0 MemTotal: … kB` 与旧版
  `Node 0 Node 0 Total: …` 两种布局；老内核缺 pgscan_* 字段 → 该字段缺席。
  `/sys/devices/system/node` 缺失（UMA 机/容器）→ 结构化 unsupported；
  单节点机 node0 照常采（D3-A）。

## #90 网络软中断面（softnet）

- `softnet.enabled=true` 时读 `/proc/net/softnet_stat`（每 CPU 一行 16 进制）
  与 `/proc/softirqs`（每向量每 CPU 计数），输出
  `kernel_monitor.softnet.{processed, dropped, time_squeeze, cpu_collision,
  received_rps, flow_limit_count}`（标签 cpu 有界）与
  `kernel_monitor.softirqs.handled_total`（标签 cpu+vector，vector 为有界
  枚举 HI/TIMER/NET_TX/NET_RX/BLOCK/IRQ_POLL/TASKLET/SCHED/HRTIMER/RCU）。
- 列映射（net/core/net-procfs.c softnet_seq_show 固定映射）：前 3 列全内核
  稳定；col8 `cpu_collision` 旧内核为真实计数、较新内核（v6.6+）已弃用恒 0
  （内核原值照报，help 注明）；col9/col10 为 received_rps/flow_limit_count；
  列数不符只报前 3 列，不猜未识别列；≥13 列内核用 col12 的 CPU 序号作标签
  （缺失退行序）。
- 与 ebpf-sensor irq 探针互补：探针给「单次软中断耗时分布」，本面给
  「积压/丢弃/计数」——dropped 与 time_squeeze 增长是 NET_RX 处理不过来的
  直接证据。
- 任一文件缺失 → 结构化 unsupported（两文件自 2.6 起同批存在）。

## #92 网卡链路层健康（netdev_link）

- `net.netdev_link.enabled=true` 时读 `/sys/class/net/*/`（sysfs 纯读，无
  exec、无特权依赖，ethtool -S/-i 归按需诊断——issue D2 建议）：输出
  `kernel_monitor.netdev.{speed_mbps, duplex, operstate, carrier,
  carrier_changes_total, mtu}`；带 `bonding/` 控制目录的设备另出
  `kernel_monitor.bond.{slaves_total, active_slave, mode, mii_status}`。
- 口径：虚拟网卡（veth/lo/bridge）speed 内核报 -1、duplex/carrier 缺文件 →
  这几条指标**缺席**（不伪造 -1/unknown 值），operstate/mtu 照常；
  carrier_changes_total 是 counter（内核累计，不能 rate 归零）。
- 与 #85 边界：#85（hw_drop/qdisc/rdma_link）是队列/丢包/RDMA 面，本采集器
  是链路协商与 bond 拓扑；「吞吐莫名下降但带宽没跑满」的链路降级/半双工/
  carrier 抖动/bond 成员掉线先看这里。
- 开关默认关：接口数 × ~6 + bond 数 × 4 新增序列，按节点角色显式开。

## #86 任务延时核算（delayacct）

- `delayacct.enabled=true` 时经 taskstats generic netlink（`TASKSTATS_CMD_GET`
  + `TASKSTATS_CMD_ATTR_TGID`，逐 tgid 整组聚合）读取 8 资源累计延时
  （cpu/blkio/swapin/freepages/thrashing/compact/wpcopy/irq，内核累计纳秒），
  窗口差分后输出 `kernel_monitor.delayacct.<resource>_delay_seconds_total`
  （宿主行）与 `kernel_monitor.container.delayacct.<resource>_delay_seconds_total`
  （容器行，走 #69 归属引擎的 cgroup.procs 归属）。**不做 per-pid series**。
- 口径（与 PSI / offcpu 互补）：delayacct=内核按资源的累计等待时间账本、
  PSI=系统级 stall 占比、offcpu=阻塞栈现场。输出为**窗口差分**（本窗口新增
  等待秒数，非单调累计，rate() 不适用直接看值）；基线首轮与新任务首窗口只建
  快照不产出；任务退出窗口的尾差随内核 exit 推送丢失——周期采集器不驻留
  监听 netlink 组播，是已知限制（help/README 已写明）。
- 前提探测 `/proc/sys/kernel/task_delayacct`：缺失/≠1 → 结构化 unsupported +
  开启指引（`sysctl kernel.task_delayacct=1` 或内核参数 `delayacct`；运行时
  开启只对之后启动的任务生效）；内核未编译 CONFIG_TASKSTATS/CONFIG_TASK_
  DELAY_ACCT 同样 unsupported。struct taskstats 布局按 64 位 LP64 ABI 手算
  （clang offsetof 核对，单测锚定），32 位主机显式 unsupported。
- 成本边界：每轮一个 netlink socket、逐 tgid 查询（升序截断 `max_tasks`，
  缺省 2048）；基线轮后序列 = (1+容器数) × 8，有界。
