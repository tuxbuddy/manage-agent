# ADR-0001：relay QUIC/UDP 承载评估（manage-agent#105）

- 状态：已决策（本单不切换默认传输；不引入 quic-go 依赖）
- 日期：2026-12-17
- 范围：`manage-agent/plugins/relay` 传输层；不影响 OPEN 线协议与 E2E 内层加密

## 背景

当前 relay 的逐跳隧道是 **TCP + mTLS + yamux**（每条 yamux stream 对应一条代理流），
OPEN 帧之后透传字节；节点能力包括层级前缀路由、ACL/审计、指标、双上游主备（HA）与
A↔D 内层 TLS（E2E）。缺口与动机：

- TCP 单连接在丢包时存在传输层队头阻塞（HOL）：一条大流的丢包会拖慢同连接上的其他流；
- 无连接负载（UDP/DNS 等）当前无法承载（relay 只提供字节流）；
- QUIC 原生提供多路复用 stream、TLS 1.3、连接迁移与不可靠 datagram 扩展，值得评估。

## 备选方案

1. **保持 TCP + yamux（现状）**：成熟、部署穿透性最好、已有 mTLS/HA/E2E/压测基线。
2. **quic-go 作为可选传输（stream + datagram）**：
   - 每条链路一条 QUIC 连接，双向 stream 映射代理 stream；可用 quic-go datagram 承载 UDP；
   - 复用现有 mTLS 证书体系与 `verify_identity`/`crl_file` 校验口径；
   - `relay.transport: tcp` 保持默认，quic 仅实验开关。
3. **自研 UDP 可靠传输**：不采用（拥塞控制/丢包恢复/安全与 QUIC 重复造轮子）。

## 收益

- 跨跳丢包场景下避免单 TCP 连接 HOL：单条大流丢包不再阻塞同链路上的小流/控制流；
- QUIC 连接迁移与 0-RTT/会话恢复（后续可评估）有利于移动/弱网入口；
- 原生 datagram（RFC 9221）可作为 UDP/DNS 无连接代理的承载面；
- 单条 QUIC 连接内 stream 独立流控，与 yamux 语义接近。

## 成本与风险

- **新依赖**：引入 quic-go 及其版本升级/安全维护成本；当前仓库无该依赖。
- **安全与身份体系**：需把现有 mTLS 证书（含 SAN `relay://<node_id>`、`verify_identity`、CRL 复查）
  接入 QUIC 的 TLS 配置；CRL 复查需要在运行中主动关闭 QUIC 连接。
- **语义差异**：yamux `CloseWrite` 半关闭、`AcceptBacklog`/流上限、ping/keepalive、stream reset
  与 QUIC 的 stream FIN/RESET/IDLE_TIMEOUT/CONNECTION_CLOSE 不完全等价，需要重写会话层适配与测试；
  `OpenRequest`/`OpenResponse` 帧、路由/ACL/审计/指标可复用。
- **网络可达性**：UDP 在部分企业网/云安全组被禁；必须有 `transport: tcp` 回退与启动探测；
  Docker/K8s 需暴露 UDP 端口与健康检查。
- **中间节点与兼容**：QUIC 需逐跳支持（B/C 也要升级），混合版本节点必须协商失败回退 TCP；
  HA 主备、E2E 内层 TLS 与 1k 并发流压测都要在 QUIC 下重做基线。
- **UDP 负载是第二层能力**：QUIC datagram 只解决承载；无连接代理还需定义 flow/会话语义、NAT 超时与审计模型，
  与 stream 代理不是同一项工作。

## 兼容边界（后续若实施）

- `relay.transport: tcp` 保持默认；QUIC 仅显式实验开关（或构建 tag）启用；
- 线协议 OPEN/Hello 仍按现有 JSON 帧；Hello 可增加传输能力协商字段，旧节点按 TCP 处理；
- `relay.limits.bandwidth_mbps` / `idle_timeout_ms` / `max_streams` / `hop_limit` 语义在 QUIC 下保持一致；
- A↔D E2E 内层 TLS 建在 stream 之上，预期与传输层解耦，但需回归测试；
- 控制面配置模板仅在实验能力稳定后再开放 `transport` 字段与页面选项。

## 决策

- 本单（#105）**只落地流控**（节点级带宽令牌桶、流空闲超时、写超时收口），**不引入 quic-go、不切换默认传输**。
- QUIC/UDP 单独立项做 spike（建议分支/build tag）：
  1. quic-go 接入现有 mTLS + `verify_identity`/CRL，实现 Hello/OPEN/路由复用；
  2. 用 netem（1%~5% 丢包、50ms RTT）对比 TCP+yamux 与 QUIC 的 HOL/吞吐/p99，形成实测数据；
  3. 定义 UDP datagram 代理 API 与审计/指标边界；
  4. 给出 TCP 回退、混合版本兼容与运维（UDP 端口/防火墙）方案后再决定是否合入主线。
- 立项门槛：在真实丢包链路下，QUIC 相对 TCP+yamux 的 HOL 尾延迟改善显著且实现/依赖成本可控；
  若真实部署无 HOL 痛点，则保持 TCP 默认，不做传输层替换。
