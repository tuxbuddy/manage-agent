# relay — 通用多跳中继（L4 隧道 + 层级前缀路由）

> manage-agent 的 daemon 插件，也可作为独立二进制运行。默认关闭（`relay.enabled: false`）。

A 无法直接访问 D 时，按层级前缀逐跳转发：**A → B → C → D**。

- **每跳一条持久隧道**：TLS 1.3 双向认证（mTLS）+ [yamux](https://github.com/hashicorp/yamux) 多路复用；
- **默认反向建链**：下游主动出站连上游（D → C → B → A），天然穿 NAT/防火墙；正向可达时把链路的 `dial` 配成 `peer` 即可，协议不变；
- **前缀路由**：节点 ID 是层级前缀（如 `/dc1/zone-b/relay-c`），父节点按「最长子前缀匹配」把 `OPEN` 流转发给对应子节点；
- **协议无关**：中继只透传字节流，HTTP / gRPC / SSH / 数据库都能过；
- **端点白名单**：终点节点只转发 `expose` 里声明的服务名 → 本地地址，默认拒绝裸地址；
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
  tls:                              # 三项同时配置才启用 mTLS；全空 = 明文（仅可信内网）
    ca_file: /etc/manage-agent/relay/ca.crt
    cert_file: /etc/manage-agent/relay/relay-b.crt
    key_file: /etc/manage-agent/relay/relay-b.key
    server_name: ""                 # 缺省取对端地址主机名
  expose:                           # 仅端点节点需要
    - name: http
      addr: 127.0.0.1:18081
      allow_from: ["/dc1"]          # 允许的来源前缀；空 = 任意已认证节点
  ingress:                          # 仅入口节点需要
    - listen: 127.0.0.1:18090
      target: /dc1/zone-b/relay-c/host-d
      service: http
  limits:
    max_streams: 1024
    hop_limit: 16
    open_timeout_ms: 5000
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

- 建链：TLS（可选）→ 握手帧 `Hello{node_id}` / `HelloAck{ok, node_id}`（校验双方前缀为严格祖先/后代关系）→ yamux 会话；
- 一条代理流 = 一条 yamux stream：首帧 `OpenRequest{v, target, service, trace_id, origin, hops, deadline_ms}`，
  下游回 `OpenResponse{ok, error, message}`；`ok=true` 之后是双向裸字节拷贝（半关闭传播）；
- 错误码：`no_route`（第一跳查不到路由即拒）、`denied`（服务未暴露/allow_from 拒绝/子节点反向开流）、
  `unreachable`（下一跳断开或本地拨号失败）、`deadline`、`loop`（跳数耗尽）、`busy`（并发流超限）、`bad_request`；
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
| `relay.open_total` | counter | `result` | 按结果分类的 OPEN 次数：`ok` / `no_route` / `denied` / `unreachable` / `deadline` / `loop` / `busy` / `bad_request` |
| `relay.dial_failures_total` | counter | - | 上游链路拨号失败次数 |
| `relay.reconnects_total` | counter | - | 上游链路重连尝试次数 |
| `relay.bytes_rx_total` | counter | - | 隧道 stream 读入字节数 |
| `relay.bytes_tx_total` | counter | - | 隧道 stream 写出字节数 |

标签严格有界：仅 `relay.open_total` 带固定 `result` 标签，禁止 peer_id / target / service
等高基数维度；指标字典见 `docs/metrics-help.csv`（`group_name=relay`，配套漂移测试）。

结构化日志：隧道建立/断开、OPEN 拒绝（`trace_id` / `origin` / `target` / `service`
有界截断到 128 字节，按秒采样最多 20 条/秒防刷屏）。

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
中间节点重启后路由摘除与自动重连、父 dial 子正向链路 + 明文模式。
