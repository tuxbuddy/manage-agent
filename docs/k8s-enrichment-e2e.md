# ebpf-sensor 真实 K8s 节点联调（CRI 容器关联）

- 相关：manage-agent#63（判据「真实环境未验证」的验收载体）、TuxBuddy Epic#10
  覆盖项⑦、manage-agent#15（CRI 富化实现）
- 载体：`scripts/ci/k8s-enrichment-e2e.sh`（可重复运行，非一次性脚本）
- CI：`.github/workflows/k8s-enrichment.yml`（仅 `workflow_dispatch` 手动触发，
  不进 PR 门禁路径）

## 运行

```bash
./scripts/ci/k8s-enrichment-e2e.sh              # 本地全量运行
./scripts/ci/k8s-enrichment-e2e.sh --dry-run    # 只打印执行计划（bash -n / 预检用）
./scripts/ci/k8s-enrichment-e2e.sh --keep       # 保留 kind 集群与现场排障
K8S_E2E_STRICT=1 ./scripts/ci/k8s-enrichment-e2e.sh   # 缺前置 = 红灯（CI 用）
```

前置：docker / kubectl / kind / go / python3。本地缺 kind 时脚本显式
`SKIP: ...` 退出 0（`K8S_E2E_STRICT=1` 时改为失败）；CI 由 workflow 用
sig.k8s.io 官方发布安装 kind（版本 pin 在 workflow 内）。

## 断言（判据）

| 判据 | 内容 | 状态（2026-12-14，kind + 7.0.14-linuxkit） |
|---|---|---|
| 1 | 长生命周期测试 pod：事件 labels 携带 `container_id`(64-hex)/`namespace`/`pod_name`/`pod_uid` | **FAIL（被探针侧问题阻塞，见下）** |
| 2 | 短生命周期 pod（负缓存 10s + 刷新 5s 补全窗口内命中） | **FAIL（同上）** |
| 3 | 无 CRI socket 的 plain 容器 → `cri.status enabled=false` 显式降级 | **PASS**（harness 内自动断言通过） |

脚本对三条判据**累计失败后统一退出**（单次运行产出完整结果），失败时输出
sensor 输出尾部、`cri.status/probe.status`、reclaim 全量、pod 日志与
cgroup 现场，并把 sensor 全量 stdout 留存到
`$TMPDIR/k8s-e2e-last-sensor.out`。

## 实测过程与发现（判据 1/2 为何未绿）

本 harness 在 kind 上真实运行 9 轮，逐步排除负载侧原因后，把缺口钉死在
**探针侧**（`plugins/ebpf-sensor`，本 issue 不越界修改）：

1. **`sched_migrate_task` 字段错位（irq 探针）**：该内核 format 为
   `comm=data_loc@8, pid@12, prio@16, orig_cpu@20, dest_cpu@24`；探针按
   `comm[16]@8, pid@24` 解析 → **pid 实为 dest_cpu**。实测 Top-K 全是
   0..11 的 CPU 号、comm 为乱码。Top-K 按计数排序的 `sched.migrations`
   本是最干净的富化入口——探针修好字段序后，harness 里的「亲和性翻转」
   负载（单 pid 每秒数千次迁移）即可让判据 1/2 翻绿。
2. **跨核唤醒分类与原始 ftrace 不一致**：钉住在不同 CPU 的管道乒乓负载，
   原始 `sched_wakeup` trace 显示 python 唤醒约 45% 为跨核，irq 探针同窗
   只计入 ~0.2%（`remote_wakeups` 全系统 ~6k/15s vs trace ~570k/15s）——
   `sched.wakeup_latency` Top-K（按总延迟）因此几乎无法被测试负载命中，
   且背景进程存在慢性 ~1e9 ns/窗 的 count=1 极值压顶。
3. **memcg 直接回收不发射 `mm_vmscan_direct_reclaim_begin`**：用
   `--memory 64m` 容器 + tracefs 直接实验证实（命中限额 → OOM，begin
   计数为 0）。因此「pod 内存限额」无法驱动 reclaim 富化入口；节点级
   全局回收又会先触发 kubelet 驱逐（`memory.available<100Mi` 先于
   watermark）。reclaim 入口在真实 K8s 上需要另行设计触发方式。

以上均为**复现步骤可重复**的结论：脚本每轮都自动收集对应证据
（原始对比方法见 git log 中本文件的修订历史）。

## 已验证为绿的部分

- kind 集群生命周期（创建/复用/清理、`--keep` 现场保留）；
- sensor 构建（`CGO_ENABLED=0 GOOS=linux`）、装进节点、JSON Lines 采集；
- 节点内 CRI socket 检测（`cri.status enabled=true`，socket=
  `/run/containerd/containerd.sock`）、irq 探针启动、15s 窗口事件流；
- 测试 pod 两阶段调度、负载 CPU 可见性/亲和性现场诊断；
- 判据 3 全自动通过（`cri.status enabled=false` + `reason` 明示）。

## 判据 1/2 翻绿的前置条件

ebpf-sensor 侧修复问题 1（字段序）后原样重跑即可；若同时修复问题 2，
「跨核唤醒」腿也构成第二条命中路径。harness 与断言不需要改动。
