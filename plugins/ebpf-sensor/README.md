# ebpf-sensor — 内核级观测插件

对应 RFC：[tuxbuddy/manage-agent#1](https://github.com/tuxbuddy/manage-agent/issues/1)。

`ebpf-sensor` 以独立插件形式为 manage-agent 提供内核级观测（调度延迟、块 IO 延迟、TCP 重传/RTT、OOM 与进程异常退出），不侵入 agent 主进程；内核不兼容或探针加载失败时明确降级，不影响心跳、资产管理与任务执行。

## 当前进度

- [x] **#9 内核能力探测（Capability Detector）与探针降级决策**：实际试调用 `bpf(2)` 创建 map / 加载最小 tracepoint/kprobe 程序，检查 `/sys/kernel/btf/vmlinux`，输出结构化报告与每个探针的 `valid` / `unsupported` 决策（ringbuf 不可用时自动回退 perf_buffer）。
- [x] **#10 CPU 调度延迟探针（sched_runqlat）**：`sched_wakeup` / `sched_wakeup_new` + `sched_switch` 在内核侧聚合 run queue 延迟 log2 直方图，进程级 Top-K（LRU 上限）、上下文切换速率（自愿/被抢占）、CPU 迁移计数；`sched_wakeup_new` / `sched_migrate_task` 缺失时自动降级；无 BTF 依赖（经典 tracepoint + 手工 ctx 结构），老内核可运行。详见 `internal/probes/sched/`。
- [ ] #7 常驻 Daemon 插件生命周期
- [ ] #8 遥测管道分级与批量上报
- [ ] #11–#13 首批 P0 探针其余三项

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

## 默认部署策略

`ebpf_sensor.yml` 默认 `enable: false`、`run_on_boot: false`。在 #7（常驻 Daemon 生命周期）与 #8（分级遥测管道）落地前，不默认随 agent 启动；可通过 `-doctor` 在目标节点先行验证能力矩阵。
