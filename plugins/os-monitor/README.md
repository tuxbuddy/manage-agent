# os-monitor 插件（OS 基础指标采集面）

CPU / 内存 / 网络 / 磁盘 / cgroup / 容器维度只读采集（procfs + cgroupfs +
statfs），经 SDK 推送到 manage-agent 指标管道。运行时配置见 `app.conf.yml`，
插件清单见 `os_monitor.yml`，指标字典见仓库 `docs/metrics-help.csv`
（`group_name=os_monitor`，测试双向对账）。

## 采集开关表

| 配置节 | 开关 / 间隔 | 默认 | 说明 |
| --- | --- | --- | --- |
| `cpu.usage` / `cpu.loadavg` | `interval` | `10` | `/proc/stat` 使用率、负载均值 |
| `mem.usage` | `interval` | `10` | `/proc/meminfo` |
| `net.flow` | `interval` | `10` | `/sys/class/net/*/statistics` 差分 |
| `disk.usage` | `interval` | `30` | `df -P -B 1` 块使用率（`disk_df`） |
| `disk.util` | `interval` | `30` | `/proc/diskstats` I/O 差分（`disk_io_util`） |
| `disk.fs_health` | `enabled` + `interval` | `false` / `60` | 文件系统 inode 使用率 + 只读挂载（#88，statfs(2)+mountinfo，**默认关**） |
| `cgroup.throttle` | `interval` | `60` | cpu.stat 节流证据（负值关闭；证据面） |
| `container` | `interval` / `top_k` 等 | `60` | 容器维度指标（#69，负值关闭） |

默认关项的纪律：未开启**不注册任务、零读文件、零序列**；既有采集器输出与
关闭前逐字节一致。

## disk.fs_health（文件系统 inode / 只读挂载，#88）

- 数据源：`statfs(2)`（`golang.org/x/sys/unix.Statfs`，取 `f_files/f_ffree`，
  与 `df -i` 同源）+ `/proc/self/mountinfo`（`ro` 标志、挂载点、fstype）；
  无 exec 依赖。
- 指标：`disk_inode_usage`（(files-ffree)/files %）、`disk_inode_free`、
  `fs_readonly`（0/1），标签 `mountpoint`/`fstype`；单轮挂载点上限
  `max_mounts`（缺省 64），超限截断并以 `fs_mounts_truncated` 如实计数。
- 伪文件系统过滤沿用 `disk_df` 口径（`/dev/loop`、`tmpfs`、`udev`、
  `devtmpfs` 前缀，对 fstype 与 source 同判）。
- 边界口径：`f_files=0`（漏过滤伪 fs）不除零、不伪造——该挂载点只缺席
  inode 两指标；statfs 失败（autofs 死挂载等）只缺 inode 面，`fs_readonly`
  照常（ro 标志来自 mountinfo，不依赖 statfs）；mountinfo 不可读（非 Linux/
  权限）→ 结构化 unsupported 错误进采集器自观测。
- 只读挂载检出基于 mountinfo 的 ro 标志（内核 ext4/xfs 出错 remount ro 后
  即为真），不做真实 remount。
