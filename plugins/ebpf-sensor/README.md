# ebpf-sensor — 内核级观测插件

对应 RFC：[tuxbuddy/manage-agent#1](https://github.com/tuxbuddy/manage-agent/issues/1)。

`ebpf-sensor` 以独立插件形式为 manage-agent 提供内核级观测（调度延迟、块 IO 延迟、TCP 重传/RTT、OOM 与进程异常退出），不侵入 agent 主进程；内核不兼容或探针加载失败时明确降级，不影响心跳、资产管理与任务执行。

## 当前进度

机器可读进度块（单一真相源 = 探针注册表，`scripts/reconcile-readme.sh` 渲染，CI 对账判漂移）：

```progress-json
{
  "schema": "ebpf-sensor-progress/v1",
  "probes": [
    {
      "name": "sched_runqlat",
      "issue": 10,
      "needs_btf": false,
      "needs_prog": "prog_tracepoint",
      "transports": []
    },
    {
      "name": "blockio_latency",
      "issue": 11,
      "needs_btf": false,
      "needs_prog": "prog_tracepoint",
      "transports": [
        "ringbuf"
      ]
    },
    {
      "name": "tcp_retrans",
      "issue": 12,
      "needs_btf": true,
      "needs_prog": "prog_tracepoint",
      "transports": []
    },
    {
      "name": "oom_events",
      "issue": 13,
      "needs_btf": false,
      "needs_prog": "prog_tracepoint",
      "transports": [
        "ringbuf"
      ]
    },
    {
      "name": "reclaim_skbdrop",
      "issue": 22,
      "needs_btf": false,
      "needs_prog": "prog_tracepoint",
      "transports": []
    },
    {
      "name": "vfs_pagefault",
      "issue": 21,
      "needs_btf": false,
      "needs_prog": "prog_tracepoint",
      "transports": []
    },
    {
      "name": "irq_wakeup",
      "issue": 23,
      "needs_btf": false,
      "needs_prog": "prog_tracepoint",
      "transports": []
    },
    {
      "name": "offcpu",
      "issue": 16,
      "needs_btf": false,
      "needs_prog": "prog_tracepoint",
      "transports": []
    },
    {
      "name": "profile_oncpu",
      "issue": 16,
      "needs_btf": false,
      "transports": [],
      "perf_event_only": true
    },
    {
      "name": "fs_ext4",
      "issue": 44,
      "needs_btf": false,
      "needs_prog": "prog_tracepoint",
      "transports": [
        "ringbuf"
      ]
    },
    {
      "name": "kernel_anomaly",
      "issue": 73,
      "needs_btf": false,
      "needs_prog": "prog_tracepoint",
      "transports": [
        "ringbuf"
      ]
    }
  ],
  "shared_features": [
    "bpf_syscall",
    "btf_core",
    "tracepoint",
    "kprobe",
    "ringbuf",
    "perfbuf",
    "fentry",
    "tracefs"
  ],
  "capability_checks": [
    "btf",
    "bpf_syscall",
    "map_ringbuf",
    "map_perfbuf",
    "prog_tracepoint",
    "prog_kprobe",
    "fentry",
    "tracefs"
  ],
  "platform": [
    {
      "issue": 7,
      "title": "常驻 Daemon 插件生命周期",
      "status": "done",
      "evidence": "internal/plugin/daemon.go"
    },
    {
      "issue": 8,
      "title": "遥测管道分级与批量上报",
      "status": "done",
      "evidence": "internal/httpreport/telemetry.go"
    },
    {
      "issue": 9,
      "title": "内核能力探测（Capability Detector）",
      "status": "done",
      "evidence": "plugins/ebpf-sensor/internal/features/detector.go"
    },
    {
      "issue": 14,
      "title": "BPF 资源预算 / TTL / 资源隔离",
      "status": "done",
      "evidence": "plugins/ebpf-sensor/internal/budget/budget.go"
    },
    {
      "issue": 15,
      "title": "容器 / CRI / K8s 元数据富化",
      "status": "done",
      "evidence": "plugins/ebpf-sensor/internal/cri/resolver.go"
    },
    {
      "issue": 16,
      "title": "On-CPU 火焰图 / Off-CPU",
      "status": "done",
      "evidence": "plugins/ebpf-sensor/internal/probes/profile/profile.go"
    },
    {
      "issue": 20,
      "title": "共享特性位对齐与宿主侧探针租约",
      "status": "done",
      "evidence": "plugins/ebpf-sensor/internal/lease/lease.go"
    }
  ]
}
```

- [x] **#9 内核能力探测（Capability Detector）与探针降级决策**：实际试调用 `bpf(2)` 创建 map / 加载最小 tracepoint/kprobe 程序，检查 `/sys/kernel/btf/vmlinux`，输出结构化报告与每个探针的 `valid` / `unsupported` 决策。
- [x] **#10 CPU 调度延迟探针（sched_runqlat）**：`sched_wakeup(+new)` + `sched_switch` 内核侧 log2 直方图聚合、进程级 Top-K（LRU）、上下文切换速率（自愿/被抢占）、CPU 迁移；无 BTF 依赖（经典 tracepoint + 手工 ctx 结构，4.x+ 可运行）；`sched_wakeup_new` / `sched_migrate_task` 缺失自动降级；runq_start 孤儿 TTL 清扫。
- [x] **#11 块设备 IO 探针（blockio.latency）**：`block_rq_issue/complete` 经典 tracepoint（4.19–6.6 布局一致，无 BTF 依赖）；(dev,sector) 配对 + 孤儿 TTL 清扫；每设备延迟直方图与读/写吞吐；慢 IO 事件（默认 100ms 阈值可配，每设备令牌桶限速）；配对丢失/rq_full/丢弃计数可观测。**三段定位 + IO 大小分布（#71，语义对齐华佗 blk_iotrace）**：补挂 `block_bio_queue`（Q）/`block_getrq`（G）可选挂载点，四时间戳拆段 Q2G=G−Q（进队列→获得请求）、Q2D=D−Q（进队列→下发驱动，含 Q2G，口径与华佗 q2d 指标一致）、D2C=C−D（下发→完成），每设备直方图批次进契约 kind `blockio.q2g/q2d/d2c`（µs）+ 最终请求大小分布 `blockio.io_size`（bytes，首个 bytes 单位 kind）；G 取 `block_getrq`（请求分配处无条件触发）而非 `block_rq_insert`（直发快路径 `blk_mq_try_issue_directly` 不触发，覆盖率随负载系统性偏置）；**降级矩阵（绝不伪造段）**：bio_queue 挂载失败停发 Q2G/Q2D、getrq 失败仅停发 Q2G（Q2D 只依赖 Q），单 IO 时间戳缺失/乱序跳过不计并计数（`stage_q_missing`/`stage_g_missing`/`stage_order_bad`/`completes_no_issue` 进 `blockio.stats`），事件带 `stages` 可用段标签、`blockio.stats` 带 `stages_unsupported` 原因。map 预算估算（1 CPU 上界 1518804 B ≈ 1484 KiB，`-map-budget` 32MiB 超限拒载护栏不变）：`dev_stats 64×(4+1336×cpus+32) + dev_zero 1×1336 + bio_q(LRU) 8192×(16+8+32) + rq_start 8192×(16+56+32) + err_buckets 1024×(8+8×cpus+32) + err_samples 16×48×cpus + slow_token(LRU) 64×(4+16+32) + blk_counters 1×152×cpus + blk_config 4 + events 64KiB`（value 尺寸随 `#71` 扩展：dev_agg=5×32 槽+7 计数=1336B，rq_start_val 加 q_ts/g_ts=56B）。
- [x] **#12 TCP 网络探针（net.tcp_retrans）**：tp_btf + CO-RE（BTF，内核 ≥5.5）；重传计数 + 目的网段前缀桶（v4 /24、v6 /48，LRU 1024）；建连延迟/超时（SYN_SENT→ESTABLISHED）；RTT 采样内核 `srtt_us`；RST 五元组快照（LRU 64 + 去重限速）；不读取任何 payload。
- [x] **#13 OOM 与进程生命周期探针（memory.oom）**：`oom/mark_victim`（经典，4.19+）逐条上报 OOM（value=1，pid/触发者/cgroup 标签，victim 元数据经 /proc 短 TTL 缓存补全并如实标注）；`tp_btf/sched_process_exit` 异常退出（信号/退出码）逐条上报、正常退出仅计数（BTF 缺失自动降级为仅计数）；fork 仅聚合计数降噪。
- [x] **#44 块设备错误与文件系统错误探针（blockio.error / fs_ext4）**：`blockio` 探针补块层错误事件——按设备聚合（rd/wr 错误计数）、错误 sector 1MiB 桶聚合（同一 LBA 区间反复出错 = 盘体劣化确定性信号）、有界热桶采样明细与每设备令牌桶限速（出现即告警语义，不按窗口归一化）；新增 `fs_ext4` 探针（`ext4:ext4_error` 经典 tracepoint，4.19–6.12 布局核对一致，无 BTF 依赖）+ `/sys/fs/ext4/<dev>/errors_count` sysfs 交叉验证，错误明细走 ringbuf（<5.8 内核降级 unsupported）。**契约边界（诚实）**：`blockio.error` 已进共享事件命名表；`fs.*` kind 尚未进 bpf-event/v1 共享表，按本地记录输出（与 offcpu.stats 同通道），kind 扩展待契约侧流程。SMART 采集为非 eBPF 能力，由仓内 `disk-health` 插件承担（用户态 smartctl/nvme-cli + kmsg 兜底）。
- [x] **#73 hungtask / softlockup 内核异常事件探针（kernel.hung_task / kernel.softlockup）**：`sched:sched_process_hang` 经典 tracepoint（4.19–6.6 布局核对一致，comm 在 pid 前，无 BTF 依赖）采集**被卡任务**（检测器 check_hung_task(t) 上报 t，非 khungtaskd 自身）；挂载前按 `/proc/sys/kernel/hung_task_timeout_secs` 判定（缺失=未编译 CONFIG_DETECT_HUNG_TASK、0=管理员禁用 → 结构化停用，华佗同款判定）。软死锁走 `fentry/add_taint` 过滤 `TAINT_SOFTLOCKUP`（=14，taint 位 ABI，4.19–6.12 恒定）——选 fentry 而非 kprobe：PT_REGS_PARM1 需 `__TARGET_ARCH` 编译期锚定，与本仓单产物 .o 跨 x86/arm64 入库的构建约定冲突，fentry 参数取自 u64 ctx 数组架构无关（需 ≥5.5 + BTF，缺失仅降级 softlockup 子路径，hungtask 照常）。契约事件逐条 value=1（重复上报按多次计数，对齐华佗）：`kernel.hung_task` 带被卡任务 pid(tid)/comm/cpu，tgid 经 `/proc/<tid>/status` 补全（补不到则缺省 + `enrichment=unresolved`，**绝不把 tid 冒充 tgid**）；`kernel.softlockup` 带当前任务 tgid/comm/cpu + `attribution=best-effort`（事件时占用 CPU 的上下文，非确定持锁者）；容器归属按被卡 tid / 当前 tgid 复用既有 CRI 富化（未解析不合入，绝不猜测）。降级矩阵：两源皆失 → Start 结构化失败不空转；`anomaly.stats` 每窗口报 hung_tasks/softlockups/event_dropped 与两源挂载状态。事件驱动零常态开销（检测器触发才执行，无热路径）；map ≈65KiB（anomaly_counters per-CPU + ringbuf 64KiB）。**契约边界**：两 kind 已进 bpf-event/v1 共享表（system-monitor fde3d51；manage-service 摄取侧同步）。
- [x] **#22 直接内存回收 + 内核丢包位置探针（reclaim_skbdrop）**：`vmscan:mm_vmscan_direct_reclaim_begin/end` 按 pid（线程级）配对，延迟 log2 直方图（µs）+ 进程 Top-K（LRU 4096），begin/end 均不读 tracepoint 专有字段（4.19→6.x 布局漂移免疫），孤儿 begin 用户态 TTL 清扫；**两条 vmscan 入口都挂（#63 实证）**：节点级全局回收走 `mm_vmscan_direct_reclaim_*`，cgroup/pod 内存限额走 `mm_vmscan_memcg_reclaim_*`——6.8 + `--memory 64m` 容器实测前者计数 0、后者 107，只挂前者则真实 K8s 上「pod 限额 → 直接回收」的富化入口恒空；两者 entry 布局一致（order@8 / gfp_flags@16、nr_reclaimed@8）共用同一套配对，窗口级 `scope` 标签（`direct`/`memcg`/`mixed`）+ `memcg_begins` 给出路径拆分、绝不把 memcg 冒充 direct；memcg tracepoint 缺失的内核降级说明（direct 路径不受影响）；`skb:kfree_skb` 内核 ≥5.17 读 reason 枚举（数值→名称由用户态从 tracefs format 的 `__print_symbolic` 表按内核版本锚定提取，表不可得时如实输出十进制码；<5.17 降级为调用点地址经 `/proc/kallsyms` 符号化，失败输出十六进制原始地址 + `unresolved` 标注，绝不伪造名称）；设备维度（(reason, ifindex) 交叉聚合、接口名经 /sys/class/net 解析）依赖 BTF，缺失自动改挂无设备程序；全部聚合内核侧完成（reason 128 / site 256 / dev 256 条目有界，超限计数可观测）。
- [x] **#21 文件系统与页缓存探针（vfs_pagefault）**：`syscalls:sys_enter/exit_{read,write,fsync}` 配对（必备，缺失 unsupported）产出 vfs.read/write/fsync µs 直方图与字节数；openat/openat2/fdatasync 可选（缺失自动降级，openat2 <5.6 仅降该子路径）；慢 fsync 阈值计数（默认 100ms，`-slow-fsync-threshold` 可配）；`memory.major_fault` 首选 `exceptions:page_fault_user`（x86，挂载前解析 tracefs format 核对 error_code 偏移=24），缺失/非 x86 回退 `/proc/vmstat pgmajfault` 窗口差值（系统级、事件带 degraded 标注）。**隐私边界**：不读 fd、不采集文件路径，仅按进程（tgid/comm，LRU 4096）与全局聚合；文件系统类型/挂载点维度需 fd→file 解析，本版本不实现。
- [x] **#23 中断/软中断/唤醒延迟探针（irq_wakeup）**：`irq:irq_handler_entry/exit` 与 `irq:softirq_entry/exit` 按槽位（IRQ 号/vec 号）独立配对（嵌套不串扰），时延 >1s 钳制并计 truncated（无负延迟离群）；设备名经 `/proc/interrupts` 用户态映射（不可见时保留 IRQ 编号，绝不编造）；softirq vec→HI/TIMER/NET_TX/NET_RX/BLOCK/IRQ_POLL/TASKLET/SCHED/HRTIMER/RCU（内核稳定 ABI），超表输出 vec<N>；`sched.wakeup_latency` 仅统计**跨核唤醒**子集（target_cpu ≠ 唤醒 CPU 的远程入队路径，与 #10 runqlat 互补，同核唤醒计 local_wakeups）——跨核判定与原始 ftrace 同口径（`target_cpu` ≠ 事件录制 CPU；7.0 实测同窗探针 0.16% vs ftrace 0.17%，字段定义逐条核对过 `sched_wakeup/format`）；Top-K 按 **count 降序**（同 count 再比总延迟，最后比 pid 保证确定性）：背景进程「count=1 的 ~1e9 ns 慢唤醒极值」不再压顶，且**不设最小计数门槛**——不静默截断任何条目（#48 纪律）；`sched.migrations` 经 `sched_migrate_task`（可选挂载点，缺失降级），**字段序运行时解析（#63 P0 数据正确性）**：该 tracepoint 的字段序随内核变化（7.0 实测 `comm=__data_loc@8 / pid@12 / prio@16 / orig_cpu@20 / dest_cpu@24`），旧硬编码 `char comm[16]@8, pid@24` 会把 pid 读成 dest_cpu（Top-K 全是 0..N 的 CPU 号、comm 是乱码）——启动时解析 tracefs `format` 把偏移写进 BPF 配置 map，程序按运行时偏移读；解析失败只计迁移总数、不做 pid/comm 归属（绝不猜），原因随窗口 `degraded` 字段上报；全部内核侧聚合（IRQ 256/vec 32/进程 LRU 4096 有界），不逐条上报高频中断事件。
- [x] **#20（部分）共享特性位对齐**：`-doctor` 输出与 `probe-ownership.md` 同名的特性位表（`bpf_syscall/btf_core/tracepoint/kprobe/ringbuf/perfbuf/fentry/tracefs`，`btf→btf_core` 显式映射）；新增 `fentry`（试加载 `BPF_PROG_TYPE_TRACING`/fentry，需 BTF + ≥5.5）与 `tracefs`（挂载与 events 目录检查）两项探测，结论与 system-monitor `ebpf_doctor` 同口径。
- [x] **#20（补充）宿主侧本地探针租约（probe.lease）**：`internal/lease` 实现 `/run/system-monitor-probe/probe.lease` 的 `Acquire`/`Renew`/`Release`——JSON 契约字段 `owner/pid/starttime/probes/budget_bytes/acquired_at/expires_at`（RFC3339 UTC；`starttime` 为 `/proc/<pid>/stat` 第 22 字段，防 PID 复用），同目录临时文件 + rename 原子写入；读取方按 `expires_at` → pid 存活（kill(pid,0)，EPERM 保守视为存活）→ `starttime` 身份一致三级校验（缺 starttime / /proc 不可读时降级为仅 pid 判定并在状态标 `Degraded`），持有者 SIGKILL 后残留租约失效可回收；**跨进程互斥**：Acquire/Renew/Release 经同目录 `probe.lease.lock` flock 串行，多进程同时抢占恰好一个赢家（真·多进程测试钉住），锁随进程退出由内核释放不留死锁；`ebpf_sensor -probe` 挂载常驻探针前 Acquire（被有效占用时输出结构化 `lease.status {phase: conflict}` + 占用者并拒绝运行，双实例互斥），运行期按 TTL/3 续约，退出时释放；`-doctor` 输出当前租约状态。**跨仓契约**（system-monitor 侧只读，与 system-monitor#55 同口径，读取方规则见包文档）：读到租约被占用即返回 quality=unsupported + 占用者说明；字段命名与 `probe-ownership.md` 对齐，联调记录待 system-monitor 侧接入后补充。
- [x] **#15（部分）容器 / CRI / K8s 元数据富化（只读）**：`internal/cri` 三段通路——`/proc/<pid>/cgroup` 解析（cgroup v1/v2、systemd/docker 驱动、containerd/cri-o/docker 目录形态 → container_id + pod UID；宿主路径偶发 64-hex 不采信）→ 本地 CRI socket gRPC（`k8s.io/cri-api` ListPodSandbox/ListContainers，真实 proto 定义）→ 短 TTL 缓存（刷新 5s / 正缓存 30s / 负缓存 10s 可配），处理「事件先到、CRI 后同步」的短生命周期窗口补全与销毁容器缓存回收，基数上限 8192（超出宁缺毋滥）。标签命名 `container_id/namespace/pod_name/container_name/pod_uid`，挂在**全部探针的 pid 维度输出**上（#61 补齐 sched/blockio/fs/tcp/oom 与 offcpu 漏接）：reclaim/vfs/irq/sched 的 Top 标签与 Top 条目、blockio.slow 逐条 + blockio.latency 每设备「慢 IO Top-1」（`top_pid`/`top_slow_count`）、fs.error 逐条（事件新增 `tgid`）+ fs.errors 窗口 Top（`top_pid`/`top_err_count`）、net.tcp_retrans 可归属重传 Top（`top_pid`/`top_retrans` + artifact 的 `retrans_top` 逐条）、memory.oom 与 proc.exit、offcpu.top/offcpu.stacks 条目；未解析即省略、绝不猜测；富化器缺席（无 CRI socket → `cri.status {enabled:false}`，不刷屏）时事件照常产出，只是不带容器键。**归属边界（诚实）**：net.tcp_retrans 的重传归属只覆盖探针挂载后**主动建连**的连接（`connect(2)` 进程上下文记 sock→tgid，重传在 softirq 反查——绝不把被打断的任务当连接主人）；被动 accept 的服务端连接、挂载前已建立的连接与 LRU 淘汰均计入 `retrans_unattributed` 如实上报。**未落地**：与 system-monitor #42 的字段命名最终对齐（本仓无该仓源码可对照）；live 集群联调验证。
- [x] **#16（部分）On-CPU 火焰图 / Off-CPU（按需深度诊断）**：
  - **profile_oncpu（On-CPU）**：perf_event cpu-clock 采样（频率白名单 19/49/99Hz，`-profile-freq`；全机或 `-profile-pid`；PERF_SAMPLE_IP|TID|CALLCHAIN|CPU，每 CPU mmap 环 + poll 排空）；调用链用户态折叠为 folded-text：内核帧经 `/proc/kallsyms` 符号化（internal/ksym）；`-profile-pid` 单进程模式在探针启动时一次性解析目标进程 `/proc/<pid>/maps` + ELF `.symtab`/`.dynsym`（`debug/elf`，符号 vaddr 经 PT_LOAD 段换算成文件偏移，PIE/ASLR 下天然正确），用户态帧输出 `func+0xOFF`；maps 或 ELF 任一读不到（权限、被 strip、非 ELF、文件已删）即整体回退、逐帧输出十六进制，`symbolization` 字段如实标注 `user=elf-symtab` / `user=raw-address`，绝不伪造符号；每个映射文件另解析 GNU Build ID（`.note.gnu.build-id` 节，节头被剥离时回退扫 PT_NOTE 段），随 `profile.artifact` / `profile.pprof` 上报 `build_ids`（path → hex 索引）与 `build_id_quality`（缺失显式 `unsupported` + `build_id_reason`，不静默失败）——strip 后无符号表但有 Build ID 的二进制在本进程内按该键查外部符号源取符号（`debuginfo.go`，epic#15 验收②）：本地搜索路径优先（默认 `/usr/lib/debug` 的 `.build-id/xx/yyyy.debug` 布局，`-profile-debug-dirs` 逗号分隔可配，也接受目录本身即 `.build-id` 目录的 `xx/yyyy.debug` 直排形态，零外呼），未命中且 `-profile-debuginfod` 显式开启时再查 debuginfod（`-profile-debuginfod-url` 基址，默认 `https://debuginfod.elfutils.org`；**默认关闭——离线环境零外呼**，单次请求 5s 超时有界、返回体读取有上限、非 ELF 响应判未命中）；命中则 `symbolization` 标 `user=debuginfo`（与本进程 symtab 并存标 `user=elf-symtab+debuginfo`），随 `profile.artifact` / `profile.pprof` 另上报 `debuginfo_sources`（path → 来源 `local:` / `debuginfod:`）与 `debuginfo_quality` / `debuginfo_reason`（未命中显式 `unsupported` + 原因，如 debuginfod 关闭、本地未找到）；未命中保持 raw-address 回退，绝不伪造符号；全机采样（`-profile-pid=-1`）与 cgroup 过滤覆盖任意进程：按 PERF_SAMPLE_PID/TID 分组，对样本命中的进程按 PID 懒加载 `/proc/<pid>/maps` + ELF 符号表（复用单进程解析与 debuginfo 路径），LRU 缓存上限 256 进程（负缓存占一条防同一失败进程反复 IO）；被删/无权限/strip 且 debuginfo 未命中即回退 raw-address，`symbolization` 如实标注 `user=per-pid-elf-symtab[+debuginfo][+raw-address]` / `user=raw-address`，并随产物上报 `user_symbolization`（entries/hits/misses/evictions/symbolized_pids/failed_pids/raw_user_frames/last_error）与 `user_symbolization_quality`/`user_symbolization_reason`，绝不伪造符号；产物经 emit 通道 `profile.artifact` 上传（上限 1MiB/4096 行，`truncated_lines` 如实计数）；samples/lost/实际时长/cpus 一并上报；**强制时限**：默认 60s、硬上限 300s（`MaxDuration` 不可放宽），到期自动关闭全部 fd（perf_event 无内核对象残留）；采样丢失（PERF_RECORD_LOST + 用户态丢弃）计数可观测；非 Linux / 权限不足（perf_event_paranoid）时探针 failed + 结构化原因；`-profile-cgroup` 按 cgroup 过滤采样（与 `-profile-pid` 互斥，非法组合 fail-closed 拒绝）；同一批折叠聚合另经 `profile.pprof` 发射 gzip+base64 内嵌的 pprof protobuf 制品（手写编码，字段号对齐 perftools.profiles，golden 字节测试防漂移）；每次采样另发 bpf-event/v1 契约事件 `profile.oncpu`（`unit=count`，`value=采样样本数`，`artifact_ref` 指向 folded 制品，labels 含固定探针名/频率/符号化标注）——kind 已进三张表（`internal/bpfevent.EventKinds` / system-monitor 契约向量与 schema / manage-service 摄取表），向量门绿。**实测记录（debuginfod 公网，可选）**：2026-12-16 对 `https://debuginfod.elfutils.org/buildid/87a7eadc711cd002f7b00ba923179e5713498159/debuginfo`（stripped Debian aarch64 `/bin/ls` 的 GNU Build ID）实测 HTTP 200，返回字节 366128 的合法 ELF（Build ID 一致、含 debug_info）；默认仍关闭（`-profile-debuginfod` 才外呼，离线零外呼）。本地 debuginfo 路径为离线默认且已端到端用例覆盖。
  - **offcpu（Off-CPU）**：`sched:sched_switch` 配对——`prev_state != 0`（真切出：锁等待/IO 等待/内存回收等待）记切出时刻、切回算时长；被抢占不计（排队延迟归 #10 runqlat）；阈值以下样本零成本（默认 10ms，`-offcpu-threshold`）；全局 ns 直方图 + 进程 Top-K（LRU 4096）+ 孤儿切出 TTL 清扫；切出时抓 prev 任务内核栈（`bpf_get_stackid` → internal/ksym 符号化为根在前 folded 文本），按 `wait_class`（interruptible/uninterruptible/killable/frozen/stopped/other）分级随 `offcpu.stacks` 制品发射（artifact_ref / 制品字节数 / 丢失计数与 profile 制品同口径），direct-reclaim 归因边界经 `reclaim_note` 如实标注。**降级语义（#65）**：`CONFIG_STACKTRACE` 缺失 / `sysctl_perf_event_max_stack` 过小 / verifier 拒绝时自动改载无栈变体（直方图与 Top-K 照常工作），每个 `offcpu.stats` 窗口带 `stack_quality=unsupported` + `stack_reason`（原始加载失败原因），栈缺失期间**不发射** `offcpu.stacks`（无栈可报就不报，绝不伪造栈内容）；两步加载都失败 → 结构化 failed（双重原因）。**输出边界（诚实）**：bpf-event/v1 尚无 offcpu kind（走 #19 流程），仅 `offcpu.stats` / `offcpu.top` / `offcpu.stacks` 本地记录，不伪造契约事件；`prev_state` 只到 wait_class 粒度、区分不了「锁等待 vs 磁盘 IO」（同为不可中断），不臆造等待原因。
- [x] **#7 常驻 Daemon 插件生命周期（agent 侧已落地，本插件按 `mode: daemon` 接入）**：管理端 `internal/plugin` 支持 `mode: daemon`（不参与 cron 周期拉起）、`Start → Supervise → Stop` 守护循环、崩溃指数退避自动重启（1s 起步 / 60s 封顶 / 稳定 60s 归零）与 10 分钟窗口 5 次熔断（`crashloop`）、`SIGTERM → shutdown_grace_sec` 优雅停机（超时才 SIGKILL，发信号前先做 /proc/<pid>/exe 身份核验）。生命周期契约见仓根 `docs/plugin-daemon-lifecycle.md`；`ebpf_sensor.yml` 当前仍为 cron + `-doctor` 形态，切 `mode: daemon` 常驻探针模式待部署侧配置升级。
- [x] **#8 遥测管道分级与批量上报（agent 侧已落地）**：管理端 `internal/httpreport` 按 `DataType` 分流 metrics / events / artifacts 三级通道（独立队列与上传预算，大指标批次不再阻塞关键事件），events/artifacts 溢出落盘 spool（原子写、FIFO、容量配额、重启后补发、原始时间戳不丢），自监控 `dropped_total{data_type,reason}` / spool 积压 / 补发计数；SDK 侧长连接复用 + `PushMetricsDataBatch` 批量分帧（>200 KiB）。管道契约见仓根 `docs/telemetry-pipeline.md`。本插件 `-probe` 输出的 bpf-event/v1 JSON Lines 与传感器本地记录经 stdout 进入该管道（`internal/emit` 过渡通道，见该包注释）。
- [x] **#14 BPF 资源预算 / TTL / 资源隔离**：`-map-budget`（默认 32MiB）sensor 级 map 内存预算——每个探针在加载前以未加载的 CollectionSpec 逐 map 估算（per-CPU 按 CPU 数放大，公式见 `internal/budget`），超限探针拒绝加载并输出结构化 `budget.status {phase: overload}` + `probe.status {phase: skipped}`；启动时尝试提升 `RLIMIT_MEMLOCK` 至无穷（≤5.10 内核需要；≥5.11 由 CAP_BPF 管理），结果如实记录 `budget.status`；TTL 看门狗已随 `probes.Run` 落地（`-ttl` 到期自动卸载，逐探针独立计时）；进程级隔离 = 独立插件子进程（SIGKILL 时内核自动回收其全部 BPF program/map）。**开销自观测（#83，补 #14 未落地项）**：`-overhead-interval` 默认 0 = 关闭（不启动采样循环、不调用 bpf info 系统调用）；显式 >0 开启后周期输出本地记录 `record=sensor.overhead`——逐探针逐 BPF program 的 `run_time_ns`/`run_cnt`（`BPF_OBJ_GET_INFO_BY_FD` 的 `bpf_prog_info`，经 `BPF_ENABLE_STATS` 或 sysctl `kernel.bpf_stats_enabled=1` 取数，内核 <5.8 或 stats 未开启时字段缺席 + 结构化 reason、绝不伪造 0）窗口差分得内核 CPU 时间；进程级 `/proc/self/status` VmRSS 与 `/proc/self/stat` utime/stime（USER_HZ=100、单核百分比，与 #52 判据同口径）；map 级逐 map 实际 memlock 字节对照 `budget.status` 同源估算与预算余量；指标标签仅探针名（有界枚举），字典行进 `docs/metrics-help.csv`（group `ebpf_sensor`）并由 `internal/overhead/dictionary_test.go` 漂移门锁定。**cgroup 自纳管**：按下方「cgroup 隔离说明」定案**不自动自纳管**（部署侧负责隔离，当前只读上报 `budget.status.cgroup`）。

### cgroup 隔离说明（#14）

sensor 进程**不自动把自己写进 cgroup**（自纳管需要操作 `/sys/fs/cgroup`，与宿主 cgroup 拓扑/权限强耦合，误操作风险大于收益）。推荐部署形态：由宿主（systemd slice / containerd 容器 / agent 的 internal/cgroup 管理）把 `ebpf_sensor` 放入独立 cgroup，限制 CPU/Memory；sensor 自身只读取并上报当前 cgroup 路径（`budget.status.cgroup`，不可得时如实 `unknown`）。因 sensor 是独立进程，其持有的全部 BPF 资源在进程被 SIGKILL 时由内核自动回收，不会波及 manage-agent 主进程心跳。

## 事件输出（bpf-event/v1 契约）

`-probe` 模式按行输出 JSON：契约事件（`internal/bpfevent` 共享校验器把关）、
直方图产物（与事件经 `artifact_ref` 配对）、`probe.status` 等本地记录。
直方图批次事件的 `value` 为代表分位（p99，桶上界近似），完整直方图在产物行。

## BPF 对象编译

探针 BPF C 源码位于各探针包的 `bpf/` 子目录（自包含头文件在
`internal/probes/bpf/`，含 vendored libbpf 头，双许可 BSD-2-Clause/LGPL-2.1）。
`go generate ./...` 用 bpf2go 交叉编译（需要带 BPF 后端的 clang，可用
`BPF_CLANG` 指定路径），产物 `*_bpfel.o / *_bpfeb.o` 与生成的 Go 绑定随源码
入库，因此常规构建不依赖 clang。

## 构建与自测

本模块仅依赖 `golang.org/x/sys`（纯 Go 系统调用，无 CGO），可直接静态编译：

```bash
cd plugins/ebpf-sensor
go build ./...
go vet ./...
go test -race ./... -count=1

# 在目标 Linux 节点上查看能力报告与各探针决策（macOS 上运行会明确报告 unsupported）
CGO_ENABLED=0 go build -o /tmp/ebpf_sensor ./cmd/sensor
/tmp/ebpf_sensor -doctor
```

## 能力探测项

| 检查项 | 含义 | 不满足时的典型原因 |
| --- | --- | --- |
| `btf` | `/sys/kernel/btf/vmlinux` 存在且非空 | 内核未启用 `CONFIG_DEBUG_INFO_BTF`，CO-RE 重定位不可用 |
| `bpf_syscall` | `bpf(2)` 可达且可创建基础 `ARRAY` map | seccomp 拦截、缺少 `CAP_BPF`/`CAP_SYS_ADMIN`、内核无 `CONFIG_BPF_SYSCALL` |
| `map_ringbuf` | 支持 `BPF_MAP_TYPE_RINGBUF` | 内核 < 5.8 或未启用 ringbuf → 回退 `perf_buffer` |
| `map_perfbuf` | 支持 `BPF_MAP_TYPE_PERF_EVENT_ARRAY` | 内核过老或配置裁剪 |
| `prog_tracepoint` | 最小 `TRACEPOINT` 程序通过 verifier | 权限不足或 verifier/LSM 拒绝 |
| `prog_kprobe` | 最小 `KPROBE` 程序通过 verifier | 权限不足或内核未启用 kprobe |
| `fentry` | 解析 vmlinux BTF 中候选函数后试加载最小 `BPF_PROG_TYPE_TRACING`（fentry）程序 | 缺少内核 BTF 或内核 < 5.5，或权限不足 |
| `tracefs` | tracefs 已挂载且 `events/` 目录可读 | tracefs 未挂载（容器/锁内核常见），tracepoint 探针不可用 |

## 默认部署策略

`ebpf_sensor.yml` 默认 `enable: false`、`run_on_boot: false`：#7（常驻 Daemon 生命周期）与 #8（分级遥测管道）均已落地（见上），默认禁用是**部署策略选择**（内核探针需显式评估节点权限与资源预算），不是能力缺失；可通过 `-doctor` 在目标节点先行验证能力矩阵，再按需开启。
