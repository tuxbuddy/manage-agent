// SPDX-License-Identifier: GPL-2.0
/*
 * anomaly_kern.c — 内核异常事件探针（manage-agent#73）的 BPF 侧实现。
 *
 * 事件源（对齐华佗 core/events/system_{hungtask,softlockup}.go）：
 *   - hungtask：sched:sched_process_hang 经典 tracepoint——
 *     CONFIG_DETECT_HUNG_TASK 的 hung_task 检测器每次上报被卡任务触发一次
 *     （kernel/hung_task.c: check_hung_task(t) → trace_sched_process_hang(t)，
 *     entry 的 pid/comm 即**被卡任务**，不是 khungtaskd 自己）；重复上报按
 *     多次计数（与华佗语义一致）。4.19/6.6 entry 布局核对一致：
 *     ent(8) comm[16](8) pid(4)(24)——comm 在 pid 之前（与 block 类相反）。
 *   - softlockup：fentry/add_taint 过滤 TAINT_SOFTLOCKUP——软死锁检测器
 *     （kernel/watchdog.c 报告 "BUG: soft lockup" 时）打此 taint，是软死锁
 *     在内核里的唯一稳定落点；其余 add_taint 调用（模块加载等）零成本返回。
 *     走 fentry + BPF_PROG（参数取自 u64 ctx 数组，**架构无关**）而非
 *     kprobe/PT_REGS_PARM1：后者需 __TARGET_ARCH 编译期锚定，与本仓
 *     「单产物 .o 跨 x86/arm64 入库」的构建约定冲突。add_taint 签名
 *     （unsigned flag, enum lockdep_ok）在 4.19–6.12 恒为两参。
 *     fentry 需要内核 ≥5.5 + BTF：缺失/挂载失败时用户态降级为仅 hungtask
 *     （结构化原因，绝不伪造软死锁事件）。TAINT_SOFTLOCKUP=14 是 taint 位
 *     ABI（/proc/sys/kernel/tainted 位序），4.19–6.12 恒定。
 *     当前任务 = 事件时占用 CPU 的上下文（best-effort 疑似持锁者，非确定
 *     归因——用户态标签如实标注 attribution=best-effort）。
 *
 * 事件驱动零常态开销：两挂载点仅在检测器触发时执行，无热路径轮询。
 * 计数走 per-CPU（hung_tasks/softlockups/event_dropped），用户态窗口读取
 * 清零进 anomaly.stats；事件本体经 ringbuf 逐条上报（契约 kind
 * kernel.hung_task / kernel.softlockup，value=1）。
 *
 * 降级（用户态判定，C 侧不猜）：sched_process_hang 不存在
 * （CONFIG_DETECT_HUNG_TASK=n）/挂载失败、fentry/add_taint 挂载失败 →
 * 只停用对应事件源（probe.status 如实记录）；两源皆失 → 探针启动失败。
 */
#include <bpf/sensor_bpf.h>

#define ANOMALY_HUNG_TASK  1
#define ANOMALY_SOFTLOCKUP 2

/* TAINT_SOFTLOCKUP（include/linux/panic.h；taint 位 ABI 永不重排）。 */
#ifndef TAINT_SOFTLOCKUP
#define TAINT_SOFTLOCKUP 14
#endif

/* sched:sched_process_hang entry（4.19–6.6 一致）：
 * ent(8) comm[16](8) pid(4)(24)。 */
struct tp_sched_process_hang {
	__u64 _ent;
	char comm[16];
	__u32 pid;
};

/* 统一事件载荷（ringbuf；bpf2go -type 生成 Go 镜像，40 字节）。
 * pid 语义按 type 区分：
 *   - hung_task  = 被卡任务 tid（entry 的 tsk->pid；tgid 用户态经 /proc 补全，
 *                  补不到就缺省，绝不把 tid 冒充 tgid）；
 *   - softlockup = 当前任务 tgid（bpf_get_current_pid_tgid >> 32）。 */
struct kernel_anomaly_event {
	__u64 ts_ns;
	__u32 type;
	__u32 pid;
	__u32 cpu;
	__u32 _pad;
	char comm[16];
};

/* 每 CPU 计数器（窗口统计；重复上报按多次计数）。 */
struct anomaly_counters {
	__u64 hung_tasks;
	__u64 softlockups;
	__u64 event_dropped;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct anomaly_counters);
} anomaly_counters SEC(".maps");

SENSOR_DEFINE_EVENTS(events, 65536);

static __always_inline struct anomaly_counters *counters(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&anomaly_counters, &key);
}

/* hungtask：被卡任务上报（每检测周期每卡任务一次）。 */
SEC("tracepoint/sched/sched_process_hang")
int tp_sched_process_hang(struct tp_sched_process_hang *ctx)
{
	struct anomaly_counters *c = counters();
	if (c)
		c->hung_tasks++;

	struct kernel_anomaly_event evt = {
		.ts_ns = bpf_ktime_get_ns(),
		.type = ANOMALY_HUNG_TASK,
		.pid = ctx->pid,
		.cpu = bpf_get_smp_processor_id(),
	};
	__builtin_memcpy(evt.comm, ctx->comm, sizeof(evt.comm));
	if (SENSOR_EMIT_EVENT(ctx, events, &evt, sizeof(evt)) != 0 && c)
		c->event_dropped++;
	return 0;
}

/* softlockup：只认 TAINT_SOFTLOCKUP 的 add_taint 调用（fentry，架构无关）。 */
SEC("fentry/add_taint")
int BPF_PROG(fentry_add_taint, unsigned int flag, unsigned int lockdep_ok)
{
	if (flag != TAINT_SOFTLOCKUP)
		return 0;

	struct anomaly_counters *c = counters();
	if (c)
		c->softlockups++;

	struct kernel_anomaly_event evt = {
		.ts_ns = bpf_ktime_get_ns(),
		.type = ANOMALY_SOFTLOCKUP,
		.pid = (__u32)(bpf_get_current_pid_tgid() >> 32),
		.cpu = bpf_get_smp_processor_id(),
	};
	bpf_get_current_comm(evt.comm, sizeof(evt.comm));
	if (SENSOR_EMIT_EVENT(ctx, events, &evt, sizeof(evt)) != 0 && c)
		c->event_dropped++;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
