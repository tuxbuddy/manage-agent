# Linux arm64 采集器配对与回退

[任务 #139](https://github.com/tuxbuddy/manage-agent/issues/139) · 2026-12-27 UTC · [发行输入](https://github.com/tuxbuddy/deploy/tree/e4bae0b/releases)

本轮验证两套配对的普通采集路径。宿主、插件二进制、app.conf.yml 和加载清单必须作为一组切换。两个宿主的版本字符串都是 0.6.0，单看版本号无法确认来源。实际部署至少同时核对宿主提交、插件来源及文件摘要。

| 使用范围 | 管理服务与宿主 | 插件和依赖 |
| --- | --- | --- |
| 已验证的旧组合 | 服务 0.4.2，宿主 v0.6.0 即 `04c5d7417d66405c2c00a3f22e127b0b1fd0c981` | 同一树的 plugins/os-monitor 和 plugins/sysinfo-collector。sdk、protocol 声明 v0.0.0，实际使用同树 ../sdk 和 ../protocol。os-monitor 的宿主引用解析到同一归档根。 |
| 已验证的候选组合 | 服务 0.9.0，宿主 `3fd5fa4e7f36489c665470d687939839525467a5` | [manage-plugins v0.2.0](https://github.com/tuxbuddy/manage-plugins/tree/v0.2.0) 即 `b32677ab576eef64aec79cc4867ed03dc6e16a34` 下两个子模块。各自引用的 sdk、protocol 均声明 v0.1.0，os-monitor 还引用 bpfevent v0.1.0。插件构建按该根提交的相对 replace 解析。 |
| 仅验证回退 | 服务 0.9.0 保持不动，将候选宿主及两插件一并换回旧组合，再切回候选 | 复用同一节点数据、配置和项目，无重新注册。未测试新旧二进制随意混装。 |

候选宿主通过 Go 模块选择 protocol/v0.2.0（`b32677a`）、sdk/v0.1.0、bpfevent/v0.1.0、policy/v0.1.0（后三者均为 `de7eca9eaac43f907aef920acca95bb67b6cdd18`）。这里要区分宿主的模块版本、插件的相对替换和套接字握手版本。两代握手都只接受 1。

同一候选加入中继后的资源开销、受控断报、积压和重启结果见 [B02 实测](reports/b02/README.md)。可选安全插件单独计量。

## 从干净源码复跑

准备含对应标签与提交的三个 Git 仓库。旧宿主来源和采集器发行压缩包摘要见 [stable.json](https://github.com/tuxbuddy/deploy/blob/e4bae0b/releases/stable.json)，候选见 [candidate.json](https://github.com/tuxbuddy/deploy/blob/e4bae0b/releases/candidate.json)。将 deploy 检出到 e4bae0b。脚本固定两份清单的 SHA-256，核验每个标签、提交及 git archive 的摘要，在全新目录展开。以后清单升级时先复核差异。它不会从旁边的工作树链接模块。

```sh
# 在 manage-agent 根目录。省略 --out 只检查输入。
python3 scripts/ci/collector-pair.py --deploy ../deploy --plugins ../manage-plugins
# CC 指向面向 aarch64-linux-musl 的 C 编译器或包装脚本。
CC="$ARM64_MUSL_CC" python3 scripts/ci/collector-pair.py \
  --deploy ../deploy --plugins ../manage-plugins --out "$NEW_OUTPUT"
GOWORK=off GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build \
  -o "$NEW_OUTPUT/unsupported-sdk" scripts/ci/testdata/unsupported-sdk.go
```

本次在 Darwin arm64 交叉构建，Go 1.27.5，CC 运行 `zig cc -target aarch64-linux-musl`（Zig 0.14.1），宿主启用 CGO 并静态链接，插件关闭 CGO。stable、candidate 各自产出 evidence.json，包含提交、链接的 Go 模块及各文件 SHA-256。下表记录实际运行的本次重建产物。不同编译器、链接参数与官方发行文件需单列，不能互换校验和。

| 相对路径 | 旧组合 SHA-256 | 候选 SHA-256 |
| --- | --- | --- |
| `manage-agent` | `5c677ff0c8eeac31f5f5efd09bf26159965dab1b42f47eb3ee1b7b9cf676a0f5` | `989dd3c6532f60f20af212ddbcf249fc8f243b1adaeafe93a4cbadafb5f17eed` |
| `plugin-conf/os_monitor.yml` | `c7bd6115449bbe900be03c5c53b6a80a01e08a58bbe1f15adeffaf31041b6f65` | `c7bd6115449bbe900be03c5c53b6a80a01e08a58bbe1f15adeffaf31041b6f65` |
| `plugin-conf/sysinfo_collector.yml` | `65e685a0cc9626bf299178021144c87c0dd5a7a19b2298b5ee17fce8e7b9e9a3` | `65e685a0cc9626bf299178021144c87c0dd5a7a19b2298b5ee17fce8e7b9e9a3` |
| `plugins/os_monitor/app.conf.yml` | `5be76ea68a64dcbc2df38fcd581542fa0203843a958400d1e36b1748fd13880e` | `5be76ea68a64dcbc2df38fcd581542fa0203843a958400d1e36b1748fd13880e` |
| `plugins/os_monitor/os_monitor` | `a8821ff99566755b8acb28cd87f61e79ea78764d5b96de5acd151b7a8b3e49c5` | `db9dd1d27d6cc70358dbca63c0d81df56a459ef23827870a5435f79d439b51f0` |
| `plugins/sysinfo_collector/sysinfo_collector` | `09ac73eb43a6ca657d695ec96e0bf67b79a9648402d7aa66c64e868b25ee78db` | `3caff3fcacccb4111e486b38bd9073cc7ba820611db0b8ebab661509887367df` |

## 再次从清单重建

脚本第二次在全新目录构建。两套共 10 个采集器、配置与清单文件逐字节一致。两个静态链接宿主的整文件摘要发生变化。按 ELF 节逐一对照，差异限于 Go build ID、调试信息与符号表，.text、.rodata 和嵌入的 Go 模块信息相同。本次没有证明宿主可逐字节复现，使用者应记录实际构建摘要，不要把任一摘要当成官方发行值。

| 第二次构建 | 宿主 SHA-256 | 本轮复验 |
| --- | --- | --- |
| stable | `10ba78ee531f8ad06da0a34022714c8f51ac10040af57d5f1f4db426f958824c` | 旧服务、旧宿主与两个内置采集器恢复心跳与事件 |
| candidate | `0019853095c35a1d29ad54341354ed2474e3de90db742389718c35f0c10e6334` | 新服务上按候选、原组合、候选连续切换，三次身份与配置一致 |

第二轮回旧和回新分别在 75.9 / 76.7 秒内观察到两路新样本。两路样本间隔依次为 78.6 / 74.8 秒、69.5 / 79.8 秒（os_monitor / sysinfo_collector）。两轮均以采样时间判断新旧。修改候选输入或指定已存在的输出目录会在构建前停止。

## 接入、观察与回退判据

在隔离 Docker 网络分别启动两套使用独立 SQLite 卷的面板。使用临时项目和节点，给两次登记分配不同的测试 MAC。首次导入主机后各签发一枚一次性注册凭据。节点持久化 data，配置启用控制面、库存上报、插件管理和 5 秒心跳，库存间隔 60 秒，关闭终端。仅挂载测试目录，不挂载宿主机根目录、Docker 套接字或任何真实凭据。注册状态文件与配置只在本机比较，不上传。

1. 在 Alpine 3.25.1 中以 `/opt/manage-agent` 为工作目录，将目标组合只读挂载到该目录。为 data 单独挂载持久目录，为 var 挂载可写 tmpfs，供 `var/chan.sock` 使用。运行 `./manage-agent -config /run/agent.yaml`。若 var 不可写，不能据进程存在判断插件数据已上报。
2. 对照项目节点、`GET /api/v1/agents/{id}/plugins`、`GET /api/v1/agents/{id}/plugin-data?plugin={name}&limit=10`、宿主日志与 `docker top`。仅计入本轮开始后新采的样本，不能把历史事件当作重启成功。两份清单都从 `plugin-conf/<name>.yml` 加载，路径为 `/opt/manage-agent/plugins/<name>/<name>`。
3. 缺失、禁用试验均使用组合的独立副本。停止宿主后只去掉 sysinfo_collector 可执行文件，或将两份清单的 enable 改为 false，再启动同一节点。恢复时换回原目录。对运行中的演练容器另用 `docker cp "$NEW_OUTPUT/unsupported-sdk" "$LAB_CONTAINER:/tmp/unsupported-sdk"`，再执行 `docker exec "$LAB_CONTAINER" /tmp/unsupported-sdk /opt/manage-agent/var/chan.sock`。它只发版本 2 握手，要求宿主明确拒绝并返回范围 [1,1]。
4. 记录候选的配置与注册文件，停止并移除演练宿主容器。保留数据目录、配置、网络、主机名与 MAC，完整切换到 stable，再切回 candidate。逐次确认项目中仍只有原节点，状态文件及配置逐字节相同，心跳推进，两路事件均有新时间戳。移除旧容器前检查它已退出，切换后检查进程树。完成后撤销演练凭据，清理专用容器和私有目录。

| 观测项 | 旧配对 | 候选配对 |
| --- | --- | --- |
| 两份默认清单 | enable 与 run_on_boot 均为 true，库存两项，均有新事件 | 同左 |
| 清单 / 事件字段 | 两份清单 v1.0.0，os_monitor 事件 v1.0.0，sysinfo_collector 事件 v0.0.1 | 同左 |
| 缺 sysinfo_collector | 记录 validate plugin failed，库存仅 os_monitor，只有它产生新事件 | 同左 |
| 禁用后重新启动 | 两项 disabled，只留宿主，53.8 秒观察期无新事件 | 同左，观察 55.7 秒 |
| 恢复默认、重启 | 两路均产生新事件，常驻进程只见宿主与 os_monitor | 同左，定时采集器完成后无需常驻 |
| 不支持的握手 | 拒绝版本 2，范围 [1,1] | 同左 |

服务 0.9.0 上从候选回旧配对，73.5 秒内取得新心跳、库存与两路新事件。切回候选用时 82.0 秒。相邻观测样本之间，回旧时 os_monitor / sysinfo_collector 分别间隔 84.4 / 74.8 秒，切回候选分别为 68.9 / 82.5 秒。整个过程中注册文件和配置未变，未出现第二个节点或残留采集进程。这是含等待库存刷新的观测值，不能据此承诺无丢点或恢复时限。

[部署演练 A10](https://github.com/tuxbuddy/deploy/issues/57) 可使用上述两个完整组合。[B02](https://github.com/tuxbuddy/manage-agent/issues/127) 需另测中继故障、积压和开销，[B03](https://github.com/tuxbuddy/manage-plugins/issues/8) 另测真实内核与双架构。本轮未覆盖 Linux amd64、特权探针、整机 systemd、连续压力和[安全传感器集成](https://github.com/tuxbuddy/manage-agent/issues/138)。
