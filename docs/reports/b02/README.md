# B02　Agent 常驻开销、中继与断报恢复

[开销 #127](https://github.com/tuxbuddy/manage-agent/issues/127) · [宿主 #138](https://github.com/tuxbuddy/manage-agent/issues/138) · [A06 配对](../../collector-pair.md) · [B06 审批](https://github.com/tuxbuddy/manage-service/issues/160) · [年度门槛 4](https://github.com/tuxbuddy/TuxBuddy/issues/36) · 2026-12-28 UTC

**本轮 RSS 在 50 MiB 内，活跃中继的单核 CPU 超过 1%，门槛 4 未过。** 同一构建下，轻载的最高五分钟均值为 0.3764%，活跃时升至 1.1299%，满载时达 1.3095%。恢复后第 70 秒首次观测到积压全空，第 80 秒确认。合成事件缺失 230 条、合成指标缺失 226 条，排空没有挽回这些数据。

![同一节点的单核 CPU、进程树 RSS、内存队列和落盘积压随时间的变化](repeat/series.svg)

[各阶段明细](repeat/summary.json) · [逐点曲线 CSV](repeat/series.csv) · [中继与缺失序号](repeat/idle.json) · [传感器重启](repeat/sensor.json) · [采集与拒绝回执](repeat/collect.json) · [环境和文件摘要](repeat/environment.json) · [复跑作业](https://github.com/tuxbuddy/manage-agent/actions/runs/52233857629/job/161527589963)

## 固定输入与计量范围

- [候选清单](https://github.com/tuxbuddy/deploy/blob/58896d547b145e16489c1433e360a6ddfc3dc32e/releases/candidate.json) 中的 manage-service v0.9.0 Linux arm64 制品，SHA-256 为 `2136bd0f5760d6e714a3832e940eff9075fc9f8621ac64d2f0d70d83a94f0018`。空库 SQLite、一次性注册、5 秒心跳、3 秒运维轮询。宿主取 [3fd5fa4](https://github.com/tuxbuddy/manage-agent/tree/3fd5fa4e7f36489c665470d687939839525467a5)，采集器与中继取 [manage-plugins v0.2.0](https://github.com/tuxbuddy/manage-plugins/tree/b32677ab576eef64aec79cc4867ed03dc6e16a34)。可选插件另取 [f4f5bb3](https://github.com/tuxbuddy/manage-plugins/tree/f4f5bb3f46bee6a3d950fdfa3d1f3497836746e1/security-sensor)，只测内层关闭时的进程。
- 复跑于 2026-12-28 05:49 UTC 开始。Ubuntu 24.04 arm64 运行机，内核 `7.0.0-1020-azure`，4 vCPU、约 15.6 GiB，Docker 28.0.4、Go 1.27.5、Zig 0.14.1。三组共用一次构建的宿主 `b910cbd8…aedb`。完整摘要见环境记录。 每个容器限 2 核、640 MiB、180 个进程。使用内部 Docker 网桥，丢弃所有 Linux capabilities，禁止提权。没有发布端口。中继仅有一跳，连接实验网桥上的固定 HTTP 回显，未配置 TLS。服务、网关、对端中继和流量发生器与受测进程组分开，仍共享实验机资源。
- 分别创建基础采集、中继、安全插件三个容器和合成节点。先确认注册、心跳、插件上报和预期进程。以容器 ID 校验 cgroup v2 的路径，再逐样本核对 init、PID、父子关系和启动时间。各容器停止后均退出码 0，进程组为空或已销毁。按阶段保留退出和重启，不拼接不同 PID 的 CPU。
- 每 5 秒读取 `cpu.stat`、`memory.current`、`memory.peak`、组内进程的 `/proc/<pid>/stat`、Agent 指标及 `data`、`var` 下文件大小。CPU 取本组 CPU 微秒增量除以实际经过的微秒再乘 100，按单核计，不除以核数。五分钟窗口为同一阶段内连续 60 个采样间隔，实长 299.5–300.5 秒。310 秒阶段各有 63 个读数。短段仅给全段均值。
- RSS 按同一采样点的整组进程求和，可能重复统计共享页。组内存为 cgroup 的独立口径，包含页缓存等费用。表中列采样峰值，生命周期水位与逐进程读数见 JSON。磁盘包括本轮 Agent 数据和状态，CSV 同时给逻辑字节、分配字节与待补发字节。队列不含已取出且正在上传的条目。短时峰值可能落在两个样本之间。
- `os_monitor` 按清单每 10 秒采集、60 秒上传。短时 `sysinfo_collector` 的上报成功由网关计数，5 秒进程快照可能错过其存活期，期间消耗计入 cgroup 累计值。三组各收到 14 次系统信息上报。 没有启动内核探针、深度诊断、Falco 或 auditd。BPF map 的占用与卸载均未测。
- [原 25 小时实测](https://github.com/tuxbuddy/manage-agent/issues/127#issuecomment-8109064703)中，6 个容器样本有效，另 1 个因 Pod 重启仅采到 1.9 小时，排除。原记录另列的未注册旧宿主进程在 25 小时内增长约 1.4–3.4 MB。本轮未接入或清理这些宿主，也未用历史结果代替当前候选的长稳证据。

## 分阶段预算

整组 RSS 对照 50 MiB，单核五分钟均值对照 1%。下表 CPU 列依次为全段均值和最大完整五分钟均值。队列列按指标、事件、制品的顺序列出各自峰值。落盘按条数，磁盘按逻辑字节，回显按成功与失败次数。各阶段时长以 [实测时间](repeat/summary.json) 为准。

| 阶段 | 秒 | RSS 峰值 MiB | 组内存峰值 MiB | CPU 均值 % | CPU 五分钟 % | 队列峰值 | 落盘 | 磁盘 B | 回显成功 / 失败 |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: |
| 基础采集 | 310 | 33.445 | 16.363 | 0.1742 | 0.1750 | 0 / 0 / 0 | 0 | 74,233 | 0 / 0 |
| 空闲中继 | 310 | 41.031 | 17.945 | 0.1735 | 0.1740 | 0 / 0 / 0 | 0 | 74,232 | 0 / 0 |
| 轻载中继 | 310 | 46.645 | 23.660 | 0.3760 | 0.3764 | 0 / 0 / 0 | 0 | 74,232 | 620 / 0 |
| 活跃中继 | 310 | 46.852 | 23.512 | 1.1287 | **1.1299** | 0 / 0 / 0 | 0 | 74,232 | 3,093 / 0 |
| 断报 | 310 | 47.539 | 24.309 | 1.1749 | **1.1757** | 0 / 23 / 0 | 24 | 79,051 | 3,095 / 0 |
| 满载 | 310 | 48.141 | 24.934 | 1.3091 | **1.3095** | 256 / 512 / 0 | 64 | 87,180 | 3,096 / 0 |
| 恢复 | 310 | 47.746 | 24.312 | 1.2846 | **1.2898** | 158 / 409 / 0 | 64 | 87,123 | 3,095 / 0 |
| 重启后 | 60 | 47.289 | 23.887 | 1.1408 | 无窗口 | 0 / 0 / 0 | 0 | 74,232 | 600 / 12 |
| 停止回显 | 310 | 47.414 | 24.016 | 0.1704 | 0.1711 | 0 / 0 / 0 | 0 | 74,232 | 0 / 0 |
| 另加关闭态插件 | 310 | 44.871 | 19.117 | 0.1786 | 0.1785 | 0 / 0 / 0 | 0 | 74,233 | 0 / 0 |
| 熔断后 | 30 | 41.184 | 18.191 | 0.1860 | 无窗口 | 0 / 0 / 0 | 0 | 74,233 | 0 / 0 |

三个场景共 587 个采样点。轻载和活跃档分别按每 0.5 秒和每 0.1 秒请求一次 16 KiB 固定响应，单客户端串行发送，每次新建连接。空闲组也有对端连接和预检回显，表内不计预检。空闲、轻载、活跃、断报、满载、恢复、重启与回落在同一容器顺序进行。轻载一次通过不足以推断最大安全吞吐。

- 空闲中继比独立基础采集的整组峰值高 7.586 MiB。活跃档相对之前空闲段高 5.821 MiB。整组峰值与进程峰值各按自身采样点计算，不把不同时刻的峰值相加。
- 活跃阶段中继进程的五分钟 CPU 最高均值为 0.9667%，宿主为 0.1567%，常驻采集器为 0.0067%。满载阶段分别为 0.9736%、0.3300%、0.0067%。中继为主要贡献者，积压时宿主开销也上升。进程按时钟节拍计，整组以 cgroup 为准。
- 满载时整组 RSS 峰值 48.141 MiB，距预算仅 1.859 MiB。中继组生命周期 `memory.peak` 为 27.133 MiB，共享页和记账方法会使两者有差异。停止流量后 310 秒内 CPU 五分钟均值降至最高 0.1711%，RSS 末值 44.309 MiB，仍高于初始空闲段峰值 41.031 MiB。未观测到持续回到原空闲水位，不能据此判定泄漏。

## 断报、满载与恢复

只对插件上报端点返回受控 503，心跳和控制请求仍可通行。中继保持活跃。断报开始时经本地 SDK 握手和 Unix 套接字送入 24 条合成直方图，满载开始时再送入 680 条直方图和 380 条指标。41 型直方图仅模拟载荷，不涉及实际内核采样。网关用原始压缩帧摘要匹配合成序号，HTTP 200 且业务码为 0 才计接收。服务端另以直方图入库计数增量对账。

- 采用宿主的 [256、512、64 条内存队列](../../../internal/httpreport/plugin_reporter.go) 和 3 次上传尝试。实验故意将落盘上限设为 64 条、16 MiB，补发限额设为 20 条/秒。按原有 5 秒周期尝试补发。这是触发满载的实验配置，不能外推到所有部署。
- **事件。** 704 条合成事件中，网关确认接收 474 条，服务直方图新增 474 条，重复和过期均为 0。落盘 294 条，达到条数上限后淘汰 230 条，其余 64 条补发成功。704 − 474 = 230，未记录其他事件或制品丢弃。落盘字节采样峰值 12,948 B，整组数据目录分配峰值 352,256 B。
- **指标。** 380 条合成指标中确认接收 154 条，重复 0，缺失 226 条。宿主指标队列溢出丢弃 123 条，上传失败丢弃 108 条，合计 231 条。额外 5 条在合成指标开始前已计入断报阶段，归入背景采集。只有成功回执和缺失序号可逐条核对，丢弃原因按计数器对账。
- **失败请求。** 故障注入返回 830 次 503，恢复阶段收到 112 次 429，其中事件 77、合成指标 33、其他插件 1、其他请求 1，心跳限流为 0。807 次常规上传失败加 134 次补发失败，正好等于 830 次受控断报加 111 次插件限流。失败尝试与最终丢失分别统计。[候选服务限速](https://github.com/tuxbuddy/manage-service/blob/2ba74293b723f689224e5a9be7e9fbae681aee4d/internal/transport/http/middleware/agent_token.go#L66)为每节点平均 10 次/秒、短时 20 次，实验保留原设置。
- **排空。** 解除断报时队列有 158 条指标、409 条事件，磁盘有 64 条，共 631 条。第 60 秒磁盘待补发归零，第 65 秒仍有 37 条事件，第 70、75、80 秒内存和磁盘均空，此后未再出现采样积压。时间为首次空样本与连续三次确认时刻，不能精确到最后一条在途请求完成的瞬间。

恢复段结束后，仅在实验容器内核对并终止中继子进程。1.046 秒观察到新 PID，1.298 秒回显成功。12 次回显失败均位于上段末次采样与重启后首个采样之间，在表中计入重启段。随后 60 秒完成 600 次回显。所有阶段累计成功 13,599 次。

## 安全插件单列

基础和普通中继的所有快照均无安全插件进程。只打开外层、内层保持关闭后，安全插件在全部 63 个稳态快照中存在，进程 RSS 峰值 3.812 MiB，五分钟 CPU 未累计到可见的时钟节拍，未收到其上报。整组峰值比空闲中继高 3.840 MiB，整组五分钟最高均值相差 0.0045 个百分点。此增量只适用于关闭态，不能代表运行检测引擎的开销。

对该子进程受控注入 5 次退出。前 4 次分别在 1.052、2.059、4.075、8.056 秒看到新 PID。第 5 次触发熔断，连续 18.091 秒检查未见进程，此后 30 秒采样亦未出现。末次整组 RSS 为 40.902 MiB。

宿主[进程管理](../../../internal/plugin/manager.go)没有转发插件的标准错误。单看容器日志无法判定内层开关。用同一二进制、同一清单只打开外层，另在无网络、只读、无额外能力的 Linux arm64 容器复查，5 秒时仍在运行，只有一行内层关闭提示，标准输出为 0 字节，SIGTERM 退出码为 0。见[独立记录](disabled.json)和[关闭态检查](../../../scripts/e2e/agent-budget/check_sensor.py)。

宿主策略和生命周期在 macOS arm64 上通过 27 项竞态用例，另有 3 项依赖 Linux 进程身份校验。将同一份宿主插件包编译为 Linux arm64 测试程序，在断网、只读、低权限容器中补跑，8 个守护进程测试均通过，含正常停止、宽限期届满强制回收和禁用后重新启用。该组使用一次性测试子进程。见 [Linux 输出](daemon-linux.txt)。原生 Linux 可运行 `go test -count=1 -v -run '^TestDaemon' ./internal/plugin`。

基础组中，隔离服务向合成目标提出启用与停止请求，节点均返回 `DENIED_BY_LOCAL_POLICY`，控制面记录为 `failed`。拒绝策略同时禁止远程管理插件。另有[本地策略测试](../../../internal/httpreport/approval_boundary_test.go)在管理开关允许时验证策略仍先于控制器生效。没有对真实节点下发作业。

[固定版分流测试](../../../scripts/e2e/agent-budget/check_contract.py)确认 41 型走事件队列。见[两端输出](contracts.txt)。46 型空载荷只用于检查类型分派，宿主会将其归为指标，[服务端白名单](https://github.com/tuxbuddy/manage-service/blob/2ba74293b723f689224e5a9be7e9fbae681aee4d/internal/app/plugindata/typed.go#L201)返回不支持。没有建立另一条上报通道。C06 仍须用[插件样例](https://github.com/tuxbuddy/manage-plugins/issues/9)和[服务端台账](https://github.com/tuxbuddy/manage-service/issues/153)核对既有管道、降级、权限和真实检测开销。

## 为什么保留初次失败

[首轮作业](https://github.com/tuxbuddy/manage-agent/actions/runs/52227381553/job/161507046718) · [原始摘要](initial/summary.json) · [失败曲线](initial/series.svg) · [CSV](initial/series.csv) · [缺失序号](initial/idle.json)

两轮采用相同的宿主提交、Go 模块、编译器版本、插件文件、配置模板与服务制品。**两次独立编译的宿主文件摘要不同。** [首轮环境](initial/environment.json)为 `0f10503a…e471`，[复跑环境](repeat/environment.json)为 `b910cbd8…aedb`。未确定两次构建字节差异的原因。首次结果仅作失败记录，不与复跑拼接，预算和增量均取复跑的一次构建。

首轮生成器用带小数秒和偏移的时间。v0.9.0 的[时间解析](https://github.com/tuxbuddy/manage-service/blob/2ba74293b723f689224e5a9be7e9fbae681aee4d/internal/app/bpfevent/bpfevent.go#L455)要求整秒 UTC 和末尾 Z。离线解码复现 `bad_observed_at`，改为 `YYYY-MM-DDTHH:MM:SSZ` 后解出单条直方图。首轮合成事件 0/704 成功，服务侧非成功请求 463 次，末次采样仍积压 350 条，不能把全部失败归因于产品，亦不能把重试次数当成实际丢失条数。故障注入前已有独立的超预算观察，活跃中继 310 秒成功回显 3,093 次，整组 RSS 峰值 47.766 MiB，CPU 五分钟最高均值 1.3331%。

[中间短测](https://github.com/tuxbuddy/manage-agent/actions/runs/52233234045/job/161525605848)已读到 312 条入库，但仍有上游非成功请求，未按状态分类即停止。复跑区分受控 503、服务限流和其他错误，增加 2 次/秒轻载与重启后的无流量阶段，先跑短测再跑完整测量。

## 下一次复验

1. 中继维护者在相同响应大小、连接模式和 CPU 限额下复核每连接开销。对照连接复用与新建连接，重复测量轻载和活跃流量，保留 CPU、RSS 和回显失败率。未经复验不承诺活跃档达标。
2. Agent 与接入层联合评估补发、在途上传与心跳共享的速率，复测不同限额下的排空时间和 429。单独改变缓存条数及字节上限，继续按序号核对淘汰。丢弃未解决前不承诺无损。
3. 当前版本仍需同构建的长稳和真实内核环境，按原议题另验探针、卸载与深度诊断。可选引擎交给 C06，正向事件接收未验收。

## 如何核对或重跑

从仓库根目录执行。离线读数只需 Python 3.11+ 标准库。校验文件包含两轮原始样本、作业制品索引和独立的插件关闭、守护进程和类型分流检查记录。两轮的 JSON、CSV 和 SVG 都可由测试重新生成并逐项比较。

```bash
d=docs/reports/b02
a=scripts/e2e/agent-budget
(cd "$d" && shasum -a 256 -c SHA256SUMS.raw)
python3 -B -m unittest discover -s "$a" -p test_report.py
python3 -B "$a/report.py" "$d/repeat" --verify
# 首轮故意保留失败结果。加 --verify 时应返回非零。
python3 -B "$a/report.py" "$d/initial"
```

`--verify` 检查采样与对账。CPU 和 RSS 超标单列在 `over_cpu`、`over_rss`，未满五分钟的阶段列在 `no_5m_window`。限流按失败请求保留，`no_upstream_errors` 单列是否全程无上游错误。丢失按 `missing_fixture` 和 `cumulative` 读数，脚本退出成功不代表零损失。

可选的离线解码检查需要本仓含宿主固定提交、相邻 manage-service 仓含 v0.9.0 提交、Go 1.27.5 和两个版本的本地模块缓存。脚本只在临时归档中增加测试文件，验证畸形时间、修正后的直方图与 46 型分流，不请求服务。

```bash
python3 -B scripts/e2e/agent-budget/check_contract.py ../manage-service
```

完整重跑使用一次性原生 Linux arm64、cgroup v2、普通用户可用的本机 Docker、Go 1.27.5、Python、pip、curl、git、tar。需要完整的本仓 Git 历史及标签，并可拉取下方脚本锁定的公开来源。构建阶段联网，测量时单独创建内部网桥。使用独立空目录，从未修改的检出开始。保留 `proof` 和摘要，清理本轮工作目录即可。

```bash
set -eu
a=scripts/e2e/agent-budget
export B02_ROOT="$(mktemp -d)"
python3 -m pip install --no-deps --target "$B02_ROOT/compiler" ziglang==0.14.1
export CC="$B02_ROOT/zig-cc"
printf '%s\n' '#!/bin/sh' 'exec "$B02_ROOT/compiler/ziglang/zig" cc -target aarch64-linux-musl "$@"' > "$CC"
chmod +x "$CC"

python3 -B "$a/build.py" "$B02_ROOT/lab"
python3 -B "$a/check_sensor.py" "$B02_ROOT/lab/pair" > "$B02_ROOT/disabled.json"
python3 -B "$a/lab.py" "$B02_ROOT/lab" "$B02_ROOT/quick" --quick
python3 -B "$a/lab.py" "$B02_ROOT/lab" "$B02_ROOT/proof"
python3 -B "$a/report.py" "$B02_ROOT/proof" --curve "$B02_ROOT/series.csv" > "$B02_ROOT/summary.json"
python3 -B "$a/chart.py" "$B02_ROOT/proof" > "$B02_ROOT/series.svg"
python3 -B "$a/report.py" "$B02_ROOT/proof" --verify
```

[构建](../../../scripts/e2e/agent-budget/build.py) · [隔离场景](../../../scripts/e2e/agent-budget/lab.py) · [合成负载和中继](../../../scripts/e2e/agent-budget/fixture.py) · [采样](../../../scripts/e2e/agent-budget/meter.py) · [读数](../../../scripts/e2e/agent-budget/report.py) · [曲线](../../../scripts/e2e/agent-budget/chart.py)

运行时令牌、配置和临时 SQLite 文件随实验环境回收。清理只针对本轮创建的容器与网桥。保留的只有合成编号、计数、进程和环境摘要。合入版另加本地 Docker 套接字与输入摘要检查。原始作业代码见[首次测量](https://github.com/tuxbuddy/manage-agent/tree/a8c32d4a461e4c9612acb0abf0c1da831fefc483/scripts/e2e/agent-budget)与[复跑](https://github.com/tuxbuddy/manage-agent/tree/86ff5f7618eb0ea37f1f7e5e6914d440a1aea854/scripts/e2e/agent-budget)。临时压测作业已撤下。
