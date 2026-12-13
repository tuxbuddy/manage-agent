# 常驻 Daemon 插件生命周期（issue #7）

## 运行模式

插件 YAML 新增 `mode` 字段（默认 `cron`，历史语义不变）：

```yaml
name: ebpf-sensor
mode: daemon                  # daemon = 常驻守护；cron = 周期拉起（默认）
exec_path: /opt/manage-agent/data/plugins/bin/ebpf-sensor
enable: true
run_on_boot: true             # daemon: agent 启动即拉起；false = 等 RunNow/SetEnabled
shutdown_grace_sec: 10        # SIGTERM 后等待插件自行退出的宽限（默认 10s，上限 120s）
timeout: 99999                # daemon 忽略 timeout（不会被 7200 上限截断或误杀）
```

- `mode: daemon`：不参与 cron 周期拉起，由 Manager 负责 Start → Supervise → Stop。
- `mode` 留空且 `timeout < 0`：保持历史行为（cron 调度的常驻进程：到点时若已在跑则跳过），
  不自动升级为 daemon；需要完整守护生命周期的插件应显式声明 `mode: daemon`。
- daemon 的 cron 字段可选（给了也做形态校验）；`enable=false`（含 `run_on_boot=true`）
  的 daemon 绝不启动，运行中禁用会停止进程。

## 生命周期契约

1. **启动**：`run_on_boot=true` 时守护循环启动即拉起；否则等 `RunNow` /
   `SetEnabled(true)` 显式启动（两者表达的期望态都是「运行中」，启动失败按
   退避自动重试）。
2. **优雅停机**：停止（disable / StopNow / agent 退出）一律先向进程组发
   `SIGTERM`，等待 `shutdown_grace_sec` 让插件卸载 BPF 探针、flush 聚合数据、
   自行退出；超时未退出才 `SIGKILL` 整个进程组。身份核验（manage-agent#24
   的 /proc/<pid>/exe 双重检查）在发送任何信号之前执行，无法确认身份绝不发信号，
   也绝不谎报「已停止」。
3. **崩溃恢复**：异常退出按指数退避自动重启——1s 起步、每次翻倍、60s 封顶；
   进程连续稳定运行 60s 后退避归零。
4. **熔断（crashloop 保护）**：10 分钟窗口内连续崩溃 5 次，停止自动重启，
   状态置为 `crashloop`（防 crashloop 打满 CPU）；人工 `RunNow` 会复位熔断并
   立即拉起。
5. **stop 后不复活**：显式停止（StopNow/disable）同时取消已排期的自动重启。

## 控制面可见性

`Status`（HTTP plugin_action list / status、清单上报）新增字段：

- `mode`：运行模式；
- `restart_count`：崩溃自动重启累计次数；
- `status`：daemon 未运行时为 `idle`（等待显式启动）/ `backoff`（退避中，
  将自动重启）/ `crashloop`（已熔断，需人工介入）；运行中仍为 `running`。
- 状态优先级：`running` > `disabled`（运维声明的期望态，优先于历史退出码，
  禁用插件恒为 `disabled`）> daemon 守护态 > `failed`（仅启用中且不受守护
  的插件按最近一次非零退出码判定）。
- `last_message` / `last_exit_code`：最近一次退出的原因与码（崩溃原因可观测）。

## 与既有语义的边界

- 超时回收（monitor 循环 `IsTimeout → Stop`）对 daemon 完全关闭：daemon 的
  生命周期只属于守护循环；cron 插件的回收语义不变。
- `runScheduled` 对 daemon 直接跳过：cron 表达式即使配置了也不会拉起/重启 daemon。
- 结果 Outbox / 命令回执（issue #3）与插件遥测（issue #8）不受影响。

## 测试

`go test -race ./internal/plugin` 覆盖：

- daemon 启动后持续运行、不被 timeout 截断误杀（`TestDaemonStartsAndKeepsRunning`）；
- 崩溃退避重启与计数上报（`TestDaemonCrashRestartWithBackoff`）；
- 连续崩溃熔断 + crashloop 状态快照可见 + 人工复位（`TestDaemonCrashloopBreaker`）；
- SIGTERM 清理退出 / 宽限超时 SIGKILL 兜底（`TestDaemonGracefulStopSIGTERM`、
  `TestDaemonGracefulStopTimeoutFallsBackToKill`，依赖 /proc，仅 Linux）；
- enable=false 停止 / enable=true 恢复（`TestDaemonDisableStopsAndEnableRestarts`，
  仅 Linux）；
- 显式停止后不自动重启（`TestDaemonStopNowNoRestart`）。
