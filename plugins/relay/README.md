# relay — 通用多跳中继（L4 隧道 + 层级前缀路由）

> manage-agent 的 daemon 插件，也可作为独立二进制运行。默认关闭（`relay.enabled: false`）。

A 无法直接访问 D 时，按层级前缀逐跳转发：**A → B → C → D**。

- **每跳一条持久隧道**：TLS 1.3 双向认证（mTLS）+ [yamux](https://github.com/hashicorp/yamux) 多路复用；
- **默认反向建链**：下游主动出站连上游（D → C → B → A），天然穿 NAT/防火墙；正向可达时把链路的 `dial` 配成 `peer` 即可，协议不变；
- **前缀路由**：节点 ID 是层级前缀（如 `/dc1/zone-b/relay-c`），父节点按「最长子前缀匹配」把 `OPEN` 流转发给对应子节点；
- **协议无关**：中继只透传字节流，HTTP / gRPC / SSH / 数据库都能过；
- **端点白名单**：终点节点只转发 `expose` 里声明的服务名 → 本地地址，默认拒绝裸地址；
- **端到端内层加密（默认关）**：入口 A 与端点 D 可在 OPEN 流内再做一次 TLS 1.3 双向认证，B/C 只透传密文；
- **双上游主备（默认关）**：同一父节点可配置 priority 主备多条链路，备链路预热待命，主链路断开立即接管；
- **限额与超时**：`max_streams` / `hop_limit` / `open_timeout_ms`，超限返回明确错误码。

## 角色

| 角色 | 配置 | 说明 |
| --- | --- | --- |
| 入口 Ingress（A） | `ingress: [{listen, target, service}]` | 本地端口转发到目标节点的服务；也可作为库直接调 `Node.Dial(ctx, target, service)` |
| 中继 Relay（B/C） | `listen` + `links` | 只持有子会话与路由表，按前缀转发流；无业务状态、不落盘 |
| 端点 Endpoint（D） | `expose: [{name, addr, allow_from}]` | 收到 `OPEN` 后校验服务名与来源前缀，再拨本地地址 |

同一二进制可扮演任意角色；一个节点也可以同时是入口/端点。

## 配置

独立运行：根节点即配置（见 `app.conf.yml`）；agent 插件：配置位于插件清单
`<plugins_conf_dir>/relay.yaml` 的顶层 `relay:` 段（agent 启动插件时以
`MANAGE_PLUGIN_CONFIG` 环境变量传入清单绝对路径）。

```yaml
relay:
  enabled: true                     # 默认 false：关闭时零监听、零出站
  node_id: /dc1/zone-b/relay-b      # 层级前缀：父/子关系与路由由它决定
  listen: 0.0.0.0:9443              # 接受对端隧道；可留空
  links:
    - peer_id: /dc1/zone-b          # 对端节点前缀（握手校验）
      addr: 10.0.0.10:9443          # dial=self 时必填
      dial: self                    # self（默认）= 本节点出站连对端；peer = 对端连本节点
      priority: 0                   # 同一父 peer_id 多链路优先级（0 最高，默认 0；仅 HA 主备用）
  ha:                               # 双上游主备（manage-agent#104，默认关；两端均需开启）
    enabled: false
    failback: false                 # 默认 false：主链路恢复后不自动回切（仅预热为备链路）
  tls:                              # 三项同时配置才启用 mTLS；全空 = 明文（仅可信内网）
    ca_file: /etc/manage-agent/relay/ca.crt
    cert_file: /etc/manage-agent/relay/relay-b.crt
    key_file: /etc/manage-agent/relay/relay-b.key
    server_name: ""                 # 缺省取对端地址主机名
  expose:                           # 仅端点节点需要
    - name: http
      addr: 127.0.0.1:18081
      allow_from: ["/dc1"]          # 允许的来源前缀；空 = 任意已认证节点
      e2e: false                    # true = 该服务要求 A↔D 内层 TLS（需 e2e.enabled=true）
  ingress:                          # 仅入口节点需要
    - listen: 127.0.0.1:18090
      target: /dc1/zone-b/relay-c/host-d
      service: http
      e2e: false                    # true = 该入口转发使用 A↔D 内层 TLS（需 e2e.enabled=true）
  e2e:                              # 端到端内层加密（默认关：零证书加载、零额外握手）
    enabled: false
    tls:                            # 开启时四项必填（手工路径，文件必须存在）
      ca_file: /etc/manage-agent/relay/ca.crt
      cert_file: /etc/manage-agent/relay/relay-a.crt
      key_file: /etc/manage-agent/relay/relay-a.key
      server_name: relay-d           # 入口校验 D 证书使用的 SAN（如 DNS:relay-d）
  limits:
    max_streams: 1024
    hop_limit: 16
    open_timeout_ms: 5000
    bandwidth_mbps: 0             # 节点级总带宽上限（Mbps，0=不限，manage-agent#105）
    idle_timeout_ms: 0            # 单代理 stream 空闲超时毫秒（0=关闭，manage-agent#105）
  telemetry:                        # 运行态指标上报（默认关：零 SDK 握手/零序列/零额外 goroutine）
    enabled: false
    push_interval: 60s
  acl:                              # 访问控制（默认关；开启后默认拒绝、deny 优先）
    enabled: false
    rules:
      - source_prefix: /dc1         # OPEN origin 前缀
        target_prefix: /dc1/zone-b  # target 节点前缀
        services: [http]            # 留空 = 任意服务
        action: allow               # allow | deny
        enabled: true
  audit:                            # OPEN 审计上报（默认关）
    enabled: false
```

## 线协议

- 建链：TLS（可选）→ 握手帧 `Hello{node_id, priority, link_addr, failback}` / `HelloAck{ok, node_id}`（校验双方前缀为严格祖先/后代关系；priority/link_addr/failback 为 HA 主备元数据，缺省兼容旧版本）→ yamux 会话；
- 一条代理流 = 一条 yamux stream：首帧 `OpenRequest{v, target, service, trace_id, origin, hops, deadline_ms, e2e}`，
  下游回 `OpenResponse{ok, error, message}`；`ok=true` 之后是双向裸字节拷贝（半关闭传播）；
  - 当 `e2e=true`（两端条目均声明）时，`ok=true` 后先在 stream 内做一次 TLS 1.3 双向握手，之后透传的是内层 TLS 记录；中继节点 B/C 只做字节拷贝，看不到 HTTP 等业务明文；
- 错误码：`no_route`（第一跳查不到路由即拒）、`denied`（服务未暴露/allow_from 拒绝/子节点反向开流/e2e 两端不一致）、
  `unreachable`（下一跳断开或本地拨号失败）、`deadline`、`loop`（跳数耗尽）、`busy`（并发流超限）、`bad_request`、
  `e2e_failed`（内层 TLS 握手或协商失败，绝不降级明文）；
- 数据流只允许父节点向子节点打开；子节点反向开流一律 `denied`。

## 与 agent/控制面集成

- agent 侧：`<plugins_conf_dir>/relay.yaml` 随包分发（`enable: false` 默认关）；
- 控制台「系统管理 → 中继管理」页面保存节点配置后点「下发」：控制面渲染这份插件清单
  （`enable` + `relay:` 段），经 `plugin_action configure` 下发——agent 把 YAML 合并进既有
  清单（保留 `name`/`exec_path` 等字段）、原子写回并仅热重载 relay 插件（不退出 agent 进程）
  （agent 需开启 `control_plane.allow_plugin_management`）；
- 独立运行：`relay -config /path/to/relay.conf.yml`（或 `RELAY_CONFIG`）。

## 运行态自观测（默认关）

`relay.telemetry.enabled` 默认 `false`：关闭时不建上报 goroutine/ticker、不触发 SDK 握手、
不产生任何指标序列（零额外开销，转发路径与 r32 一致）。

开启后使用插件 SDK 指标通道（`sdk.PushMetricsData`，data_type=1 既有路径）按
`relay.telemetry.push_interval`（默认 `60s`）周期上报，插件名 `relay`：

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `relay.parent_connected` | gauge | - | 上游父隧道是否在线（1/0） |
| `relay.children` | gauge | - | 当前活跃子节点会话数 |
| `relay.streams_active` | gauge | - | 当前活跃代理 stream 数 |
| `relay.streams_total` | counter | - | 接收的代理 stream 总数 |
| `relay.open_total` | counter | `result` | 按结果分类的 OPEN 次数：`ok` / `no_route` / `denied` / `unreachable` / `deadline` / `loop` / `busy` / `bad_request` / `e2e_failed` |
| `relay.dial_failures_total` | counter | - | 上游链路拨号失败次数 |
| `relay.reconnects_total` | counter | - | 上游链路重连尝试次数 |
| `relay.failovers_total` | counter | - | 主备链路切换（故障接管/回切）累计次数（HA） |
| `relay.active_uplink_priority` | gauge | - | 当前 active 上游父链路 priority（0 最高；无 active 父链路或未启用 HA 为 -1） |
| `relay.throttle_events_total` | counter | - | 节点级带宽限速触发的读等待累计次数（manage-agent#105） |
| `relay.idle_timeouts_total` | counter | - | 因流空闲超时被关闭的代理 stream 累计数（manage-agent#105） |
| `relay.bytes_rx_total` | counter | - | 隧道 stream 读入字节数 |
| `relay.bytes_tx_total` | counter | - | 隧道 stream 写出字节数 |

标签严格有界：仅 `relay.open_total` 带固定 `result` 标签，禁止 peer_id / target / service
等高基数维度；指标字典见 `docs/metrics-help.csv`（`group_name=relay`，配套漂移测试）。

结构化日志：隧道建立/断开、OPEN 拒绝（`trace_id` / `origin` / `target` / `service`
有界截断到 128 字节，按秒采样最多 20 条/秒防刷屏）。

## 端到端内层加密（默认关，manage-agent#103）

逐跳 mTLS 只保护每一跳链路，B/C 作为 yamux 端点仍能看到 OPEN 后的业务明文。开启 E2E 后：

- **双层开关**：`relay.e2e.enabled` 默认 `false`，条目 `ingress[].e2e` / `expose[].e2e` 默认 `false`。
  总开关关闭时严格走现有 `OPEN → OK → 裸字节` 路径，不加载内层证书、零额外握手；条目开启但总开关关闭会被配置校验拒绝。
- **协议与握手复用**：内层使用 Go 标准库 TLS 1.3（双向认证：A 校 D、D 校 A），每条物理 stream 握手一次
  （D2 按 stream；拒绝长连接首次复用，避免 yamux 多流串扰）。
- **两端一致协商**：入口 `OpenRequest.e2e=true` 与端点 `expose.e2e` 必须一致；一端开一端关返回 `denied`
  （message 明确 `does not enable e2e` / `requires e2e`），静默回退明文被禁止。
- **失败 fail-closed**：内层握手失败（错误 CA、证书过期、server_name 不匹配、对端未配置等）返回 `e2e_failed`，
  关闭该 stream，不降级明文；入口侧同时记入 `relay.open_total{result=e2e_failed}`。
- **B/C 可见面**：仅 `OpenRequest` 路由头（target/service/trace_id/origin）与内层 TLS 密文；业务明文与响应不可见。
- **证书**：`e2e.tls` 的 `ca_file` / `cert_file` / `key_file` / `server_name` 四项均必填且文件必须存在（手工路径，
  控制面 CA 自动签发不在此开关范围）；两端复用各自节点证书即可（需 `serverAuth,clientAuth` EKU）。
- **性能基线**（本机 Docker 四容器链路，1000 并发流 / 10s / 同机回环）：

  | 场景 | 请求数 | QPS | 吞吐 | p50 | p95 | p99 | 峰值内存 (A/B/C/D) |
  | --- | --- | --- | --- | --- | --- | --- | --- |
  | E2E 关 | 167495 | 16589 | 1.86 Mbps | 53.46ms | 105ms | 163.19ms | 75.62 / 83.49 / 77.5 / 72.93 MiB |
  | E2E 开 | 136197 | 13443 | 1.51 Mbps | 55.85ms | 131.63ms | 360.35ms | 127.6 / 84.39 / 85.14 / 106.2 MiB |

  开启后 QPS 约 -19%、p99 约 +121%（每 stream 一次 TLS 1.3 握手 + 加解密开销）；B/C 内存基本不变，A/D 因 TLS 状态翻倍增长。

## 流控（带宽配额 / 流空闲超时 / 写超时，manage-agent#105）

默认全部关闭（`bandwidth_mbps: 0`、`idle_timeout_ms: 0`），关闭时转发路径与旧版完全一致（不建令牌桶、不启动空闲看门狗）：

- **节点级带宽配额** `limits.bandwidth_mbps`（Mbps，1 Mbps = 125000 B/s）：节点共享一个令牌桶（带 debt 排队与约 10ms 配额的单次读取上限），
  同时作用于 ingress / relay / endpoint 的 `pipe` copy 路径；允许 5% burst、多流按到达顺序公平共享，大流不会长时间独占、小流可穿插完成。
- **流空闲超时** `limits.idle_timeout_ms`：每条代理 stream 的 pipe 记录双向最近读写活动，超过阈值后关闭两端释放 stream/本地连接，
  输出结构化日志 `relay stream idle timeout`（`idle_timeout_ms` / `idle_age_ms`）并累计 `relay.idle_timeouts_total`；
  读写活动会持续刷新计时，活跃长流不被误杀；yamux 会话 keepalive 不受影响。
- **写超时**：OPEN 应答/拒绝帧写阻塞上限统一收口到节点 `open_timeout_ms`（不再使用固定 5s）。
- **指标**：`relay.throttle_events_total`（限速读等待触发次数）与 `relay.idle_timeouts_total`（空闲超时关闭流数）。
- **QUIC/UDP 评估**：决策记录见 [docs/adr/0001-relay-quic-udp.md](../../docs/adr/0001-relay-quic-udp.md)（本单不引入 quic-go、保持 `tcp` 默认传输）。

## 双上游主备（HA，默认关，manage-agent#104）

单上游故障时只能退避重连同一地址；HA 允许同一父节点配置主备多条链路（不同地址/路径）实现快速故障切换：

- **双层开关**：`relay.ha.enabled` 默认 `false`；关闭时保持 `peer_id` 不得重复的既有校验与单链路行为（逐字节等价）。
  开启后允许同一**上游父** `peer_id` 多条 `dial: self` 链路，`links[].priority` 数值越小越优先（0 最高、默认 0），
  同一父的 priority 必须唯一；关闭 HA 时重复 `peer_id`、同 priority、重复后代 peer、`priority < 0` 均被配置校验拒绝。
- **双端开启**：拨号节点配置主备 `links` 与 `ha.enabled=true`；接收备会话的父节点也需 `ha.enabled=true`，
  否则会按非 HA 规则「新会话替换旧会话」，无法保留预热备链路。
- **预热与单 active 路由**：各链路同时拨号；父节点按 Hello priority 保留全部会话，但只把最优 priority 的 active 会话写入路由表
  （备会话不写入路由；`children` 统计仍按 peer 计 1，不产生双父路由/重复子会话）。
- **快速故障切换**：active 会话关闭时在关闭回调内立即提升最优存活备链路，新请求走备会话（实测本机 Docker 链路接管 ~15ms）；
  活跃流随原会话关闭明确报错（`unreachable`/EOF），不会静默挂起。若 active 打开 stream 失败，会在同一请求内顺序尝试备候选会话。
- **回切策略**：`relay.ha.failback` 默认 `false`——发生故障接管后，主链路恢复只作为备链路预热，不自动回切（避免抖动）；
  设为 `true` 时主链路恢复自动切回 active（拨号侧通过 Hello 把 failback 策略同步给对端，保证两端 active 选择一致）。
- **两链路都断**：路由摘除后明确返回 `no_route`（父侧无子会话）/`unreachable`；每条链路独立指数退避（1s→5s + jitter），无重连风暴。
- **多入口**：同一入口节点支持多条 `ingress`（不同 `listen`）；下游节点可主动 dial 多个入口/入口前置 LB，配置校验仍拒绝重复 listen。
- **日志与指标**：初始主链路收敛输出 `relay session primary selected`（`reason=primary_ready`，不计入 failovers_total）；故障接管/failback 输出 `relay session failover`（字段 `role`=`uplink`/`child`、`peer`、`reason`=`active_closed`/`failback`、`from_priority`/`to_priority`、`from_addr`/`to_addr`、`failovers_total`）；备会话建立输出 `relay session standby`；指标 `relay.failovers_total` 只统计故障接管/回切次数（初始收敛不计），`relay.active_uplink_priority` 仅 HA 开启且存在 active 父链路时上报 priority，否则为 -1。

## 访问控制与 OPEN 审计（默认关）

- `relay.acl.enabled` 默认 `false`：关闭时不做任何裁决，行为与 r32 逐字节一致。
  开启后入口 `Dial`/中继接收 `OPEN` 均按规则裁决：deny 规则优先，命中 allow 放行，
  未匹配任何规则默认拒绝（`denied`，入口即拒、下游零 stream）；端点 `expose.allow_from`
  仍做二次校验（取交集）。
- `relay.audit.enabled` 默认 `false`：关闭时不建 reporter/goroutine、不产生事件。
  开启后入口节点记录每次 OPEN 的 trace_id/node_id/origin/target/service/result/
  duration_ms/bytes，按 1s 批量编码为 `PluginData(data_type=43)` 经插件 SDK 推给
  agent，走 events 级遥测通道（spool 补发）上报控制面。

## 构建

```bash
./build.sh   # 产出 ../bin/plugins/relay/relay 与 ../bin/plugin-conf/relay.yaml
```

## 测试

```bash
GOWORK=off go test -race ./...
```

覆盖：四节点链（A→B→C→D）ingress HTTP 与 `Dial` API、keep-alive 单流多请求、
错误面（no_route / denied / allow_from / hop_limit=loop）、mTLS 错 CA 拒链、
中间节点重启后路由摘除与自动重连、父 dial 子正向链路 + 明文模式；
E2E 覆盖：配置校验（默认关/条目开关/证书必填）、A↔D 加密链路与协商、两端不一致 `denied`、
错误 CA 返回 `e2e_failed` 且不降级明文、中间节点 B 侧抓流仅见 TLS 记录（无 HTTP 明文）；
HA 覆盖：关闭 HA 重复 peer_id 拒绝、priority/父链路/dial=self 校验、主链路断开 <1s 备链路接管与活跃流报错、
failback 默认不回切/可配回切、两链路都断 no_route 与重连退避无风暴、结构化切换日志与指标、多 ingress 同时工作；
流控覆盖：默认 0 值零开销、单流限速、大流并发时小流快速穿插、多流公平共享、ingress/relay/endpoint 三条 copy 路径限速、
静默流空闲超时关闭并释放本地连接、活跃流不被误杀、结构化空闲日志/指标与写超时收口。
