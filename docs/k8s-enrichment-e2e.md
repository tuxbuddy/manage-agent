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

| 判据 | 内容 | 状态（2026-12-14，kind v1.37.0 节点 / 7.0.14-linuxkit，本地全绿后交 CI 复跑） |
|---|---|---|
| 1 | 长生命周期测试 pod：事件 labels 携带 `container_id`(64-hex)/`namespace`/`pod_name`/`pod_uid` | **PASS**（6 条带标签事件，`e2e-enrich-a/burst-a`） |
| 2 | 短生命周期 pod（负缓存 10s + 刷新 5s 补全窗口内命中） | **PASS**（4 条带标签事件，`e2e-enrich-b/burst-b`） |
| 3 | 无 CRI socket 的 plain 容器 → `cri.status enabled=false` 显式降级 | **PASS**（`reason='no CRI socket detected (host-only enrichment)'`） |

脚本对三条判据**累计失败后统一退出**（单次运行产出完整结果），失败时输出
sensor 输出尾部、`cri.status/probe.status`、reclaim 全量、pod 日志与
cgroup 现场，并把 sensor 全量 stdout 留存到
`$TMPDIR/k8s-e2e-last-sensor.out`。

## 联调历程（三段根因，均已修复）

### 第一段：探针侧三个发现（f3686a6 修复）

早期 9 轮 kind 实跑把判据 1/2 未绿钉在探针侧，三个发现均已在
`f3686a6 fix(ebpf): k8s 联调实证修复——migrate 字段序 / wakeup Top-K /
memcg 回收入口` 修复：

1. `sched_migrate_task` 字段错位（该内核 comm=data_loc@8、pid@12，探针按
   comm[16]@8、pid@24 读 → pid 实为 dest_cpu，Top-K 全是 CPU 号）；
2. 跨核唤醒分类与原始 ftrace 不一致（~45% vs ~0.2%），wakeup Top-K 几乎
   无法被测试负载命中；
3. memcg 直接回收在该内核不发射 `mm_vmscan_direct_reclaim_begin`，reclaim
   富化入口在 pod 限额下不可达。

### 第二段：富化链整体断在「pid → /proc」（#63 复跑仍红的根因）

修完探针后判据 1/2 仍红：**整份 sensor 输出里 `container_id` 出现 0 次**，
但事件正常携带 `pid`（如 `pid=16524 python3`）。逐步取证（现场诊断工具 +
容器内 `/proc` 对照）把断点钉死在 internal/cri 的第一步：

- **cgroup 行本身没问题**。kind 节点内 pod 进程的实际 cgroup 行是
  ```
  0::/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/kubelet-kubepods-burstable-pod632ae3d4_d7f5_4fb0_8a4f_ded92e4b3a71.slice/cri-containerd-5c6e3712…e8c59.scope
  ```
  `ParseCgroupRef` 对该行能正确取出 64-hex 容器 ID（单测已补该现场用例）；
  唯一的解析缺口是 kubelet systemd 驱动把 pod UID 的连字符转成了下划线
  （`rePodUID` 原来只认 `[0-9a-f-]`），已补 `_` 并归一化还原——不过
  `pod_uid` 标签的主来源本就是 CRI `ListPodSandbox` 元数据，不受此影响。
- **CRI 也没问题**：节点内 `ListPods`/`ListContainers` 各 9 条、无错误，
  缓存 `cached_ok=9`。
- **断在 pid namespace**：eBPF 事件里的 pid 是**内核初始（根）pid
  namespace** 的编号，而 harness 用 `docker exec` 把 sensor 装进 kind 节点
  容器——那是一个**私有 pid namespace**（节点内仅 ~35 个进程，`pid 1` 是
  节点自己的 systemd）。对照实锤：
  - 事件 `etcd pid=63991`，节点内 etcd 实为 `pid=566`；事件
    `kube-apiserver pid=64086`，节点内为 `pid=664`；事件里甚至有
    `dockerd pid=274`（节点内根本没有 dockerd）；
  - 节点内 `/proc/64086/cgroup` → `No such file or directory`，节点 pid ns
    的 `ns_last_pid` 仅 ~8000，永远到不了 6 万+ 的事件 pid；
  - `/proc/<pid>/status` 的 `NSpid` 与 `cgroup.procs` 只暴露「读取者 ns
    视角」的编号（coredns 显示 `NSpid: 6642 1`、`cgroup.procs: 6642`），
    用户态在节点内拿不到根 ns 编号的任何翻译。
  于是 `Lookup(事件pid)` 对**每一个**事件 pid 都在读 `/proc` 时 ENOENT →
  返回未解析 → 一个容器标签都合不进去。宿主直跑（sensor 与事件同在根 ns）
  的拓扑不受影响，所以这个问题只有真实 kind 联调才暴露。

### 第三段：修复——命名空间无关的 pid→容器通路

`internal/cri` 新增一条 BPF 侧通路（`bpf/pidcg_kern.c` + `pidcg.go` +
`cgroupindex.go`），事件 pid 不再依赖 `/proc`：

1. **记录**：挂 `sched:sched_switch`（每次上下文切换，current=即将切出的
   任务），`bpf_get_current_cgroup_id()` 把 `(pid, tgid) → cgroup id` 记进
   哈希表。cgroup id 是 cgroup v2 kernfs 节点的 inode 号，与 pid namespace
   无关；任何能在事件里出现的任务必然在 sensor 启动后被调度过，一个时间片
   内必经历切出 → 必被记录。
2. **还原**：用户态遍历 `/sys/fs/cgroup` 用 `stat(st_ino)` 建
   `cgroup id → 路径` 索引（节点私有 cgroup namespace 只影响路径根，inode
   号仍是全局 kernfs id，映射依旧成立），拿到路径后复用既有
   `ParseCgroupRef` → 64-hex 容器 ID → CRI 短 TTL 缓存 → 标签。
3. **降级**：记录器挂不上（内核过老 / 无 BPF 权限）或非 cgroup v2，回退
   原「直接读 `/proc/<pid>/cgroup`」通路（宿主拓扑依旧正确）；两条通道
   状态如实写进 `cri.status.pid_source`（`bpf-cgroup-id` / `proc-direct` /
   `disabled`）与 `cgroup_paths`（索引条目数）。

修复后本地全量复跑（`K8S_E2E_STRICT=1 scripts/ci/k8s-enrichment-e2e.sh`）：
判据 1 = 6 条带标签事件、判据 2 = 4 条、判据 3 显式降级——**三判据全绿**；
判据 3 语义未变（无 socket 的 plain 容器仍 `enabled=false`，不挂任何 BPF）。

## 已验证为绿的部分

- kind 集群生命周期（创建/复用/清理、`--keep` 现场保留）；
- sensor 构建（`CGO_ENABLED=0 GOOS=linux`）、装进节点、JSON Lines 采集；
- 节点内 CRI socket 检测（`cri.status enabled=true`，socket=
  `/run/containerd/containerd.sock`）、irq 探针启动、15s 窗口事件流；
- BPF pid 索引挂载（`cri.status pid_source=bpf-cgroup-id`、
  `cgroup_paths` 非零）、根 ns 事件 pid → 容器标签的端到端命中；
- 测试 pod 两阶段调度、负载 CPU 可见性/亲和性现场诊断；
- 判据 3 全自动通过（`cri.status enabled=false` + `reason` 明示）。

## 已知边界（诚实话）

- BPF 记录器需要 `sched:sched_switch` tracepoint + `bpf_get_current_cgroup_id`
  （内核 ≥4.18）+ BPF 挂载权限；不满足时 `pid_source=proc-direct`，只有
  「sensor 与事件同 pid namespace」的拓扑（宿主直跑）能出标签。
- id→路径索引依赖 cgroup v2（K8s ≥1.31 已仅支持 v2）；纯 v1 主机走
  proc-direct。
- 记录表上限 131072 个不同任务：宿主拓扑超出后自动回退 proc-direct 不丢
  标签；私有 pid namespace 拓扑超出后如实少标签（kind 短生命周期集群不会
  触及）。
- 启动后从未切换出 CPU 的任务（如长跑实时进程）不会入表 → 该 pid 未解析
  （宁缺毋滥）。
- 不在 sensor 可见 cgroup 子树内的进程（同宿主其它容器）查不到 → 不猜
  标签——它们本就不属于本机 CRI 可见的容器。
