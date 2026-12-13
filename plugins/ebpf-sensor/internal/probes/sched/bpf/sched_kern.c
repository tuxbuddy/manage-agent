// SPDX-License-Identifier: GPL-2.0
/*
 * sched_kern.c — CPU 调度延迟探针（manage-agent#10）的 BPF 侧实现。
 *
 * 采集范围：
 *   - Run Queue 等待延迟分布：sched_wakeup / sched_wakeup_new 记录入队时刻，
 *     sched_switch 中目标进程真正拿到 CPU 时计算 delta 并在内核侧累加 log2 直方图；
 *   - 进程级调度等待 Top N：按 tgid 聚合（LRU 上限 4096，fork 风暴自动淘汰）；
 *   - 上下文切换速率：sched_switch 计数，并以 prev_state 区分自愿/被抢占；
 *   - CPU 迁移计数：sched_migrate_task 计数。
 *
 * 聚合全部在内核 per-CPU map 完成，用户态仅按窗口（15~60s）读取并清零，
 * 不在每次上下文切换时发事件——这是本探针没有事件 map 的原因。
 *
 * 内核版本兼容：sched_* tracepoint 的 TP_STRUCT__entry 字段布局自 4.x 起
 * 稳定（comm[16] / pid / prio / target_cpu / prev_state(long) / …），
 * 因此本文件走经典 tracepoint + 手工声明 ctx 结构的路线，
 * 不依赖内核 BTF（老内核（无 BTF）也能运行）。
 * sched_wakeup_new / sched_migrate_task 挂载失败时由用户态降级
 * （仅 sched_wakeup / 仅全局统计），不影响其余程序。
 */
#include <bpf/sensor_bpf.h>

#define SENSOR_MAX_SLOTS 32

/* ---- tracepoint ctx 结构（只声明被读取的字段；偏移与内核一致） ---- */

/* trace_event_raw_sched_wakeup{,_new}：ent(8) comm[16] pid(4) prio(4) target_cpu(4) */
struct tp_sched_wakeup {
	__u64 _ent;
	char comm[16];
	__s32 pid;
	__s32 prio;
	__s32 target_cpu;
};

/* trace_event_raw_sched_switch：ent(8) prev_comm[16] prev_pid(4) prev_prio(4)
 * prev_state(long=8，自然对齐至 32) next_comm[16](40) next_pid(56) next_prio(60) */
struct tp_sched_switch {
	__u64 _ent;
	char prev_comm[16];
	__s32 prev_pid;
	__s32 prev_prio;
	__s64 prev_state;
	char next_comm[16];
	__s32 next_pid;
	__s32 next_prio;
};

/* trace_event_raw_sched_migrate_task：ent(8) comm[16] pid(4) orig_cpu(4) dest_cpu(4) */
struct tp_sched_migrate {
	__u64 _ent;
	char comm[16];
	__s32 pid;
	__s32 orig_cpu;
	__s32 dest_cpu;
};

/* trace_event_raw_sched_process_fork：ent(8) parent_comm[16](8) parent_pid(24)
 * child_comm[16](28) child_pid(44) */
struct tp_sched_fork {
	__u64 _ent;
	char parent_comm[16];
	__s32 parent_pid;
	char child_comm[16];
	__s32 child_pid;
};

/* trace_event_raw_sched_process_exit：ent(8) comm[16](8) pid(24) prio(28) */
struct tp_sched_exit {
	__u64 _ent;
	char comm[16];
	__s32 pid;
	__s32 prio;
};

/* ---- map 定义 ---- */

/* 唤醒时间戳缓存：pid → {入队时刻, 所属 tgid}。
 * 普通 HASH（非 LRU）：更新失败可被计数（acceptance：超限丢弃可观测），
 * 由 sched_process_exit 与用户态孤儿清扫负责回收。 */
struct runq_start {
	__u64 ts;   /* bpf_ktime_get_ns() 入队时刻 */
	__u32 tgid; /* 所属进程（线程组）id；未知时等于 pid */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct runq_start);
} runq_start SEC(".maps");

/* 进程级聚合：tgid → {各 slot 计数, 累计等待 ns, 等待次数, 首见 comm}。
 * LRU_HASH：条目上限 4096，fork 风暴时自动淘汰最久未使用的进程，
 * 只影响 Top-N 归因精度，不影响全局直方图。 */
struct proc_stat {
	__u64 slots[SENSOR_MAX_SLOTS];
	__u64 wait_ns;
	__u64 wait_count;
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct proc_stat);
} runq_proc SEC(".maps");

/* pid → tgid 缓存，由 sched_process_fork 维护（线程与进程共用；
 * 未覆盖到的外部任务按 pid≈tgid 近似，Top-N 归因以 fork 事件为准）。 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, __u32);
} pid_tgid SEC(".maps");

/* 全局（每 CPU 独立累加）log2 直方图：runqlat slot 计数。 */
struct cpu_hist {
	__u64 slots[SENSOR_MAX_SLOTS];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cpu_hist);
} runq_hist SEC(".maps");

/* 每 CPU 计数器。 */
struct cpu_counters {
	__u64 switches;          /* sched_switch 总次数 */
	__u64 switches_voluntary; /* prev_state != 0（让出 CPU） */
	__u64 switches_preempt;  /* prev_state == 0（被抢占，非自愿） */
	__u64 migrations;        /* sched_migrate_task 次数 */
	__u64 start_dropped;     /* runq_start 满导致的唤醒时间戳丢失次数 */
	__u64 wakeups;           /* 唤醒事件总数 */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cpu_counters);
} runq_counters SEC(".maps");

/* ---- 帮助函数 ---- */

static __always_inline struct cpu_counters *counters(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&runq_counters, &key);
}

static __always_inline struct cpu_hist *hist(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&runq_hist, &key);
}

static __always_inline __u32 resolve_tgid(__u32 pid)
{
	__u32 *t = bpf_map_lookup_elem(&pid_tgid, &pid);
	return t ? *t : pid;
}

/* ---- 程序 ---- */

static __always_inline int track_wakeup(__s32 pid)
{
	struct cpu_counters *c;
	struct runq_start e;
	__u64 now;

	if (!pid)
		return 0;
	c = counters();
	if (c)
		c->wakeups++;
	now = bpf_ktime_get_ns();
	e.ts = now;
	e.tgid = resolve_tgid((__u32)pid);
	if (bpf_map_update_elem(&runq_start, &pid, &e, BPF_NOEXIST) != 0) {
		/* 已有条目（短时间内重复唤醒）或 map 满：覆盖写；再失败则计丢弃。 */
		if (bpf_map_update_elem(&runq_start, &pid, &e, BPF_EXIST) != 0 && c)
			c->start_dropped++;
	}
	return 0;
}

SEC("tracepoint/sched/sched_wakeup")
int tp_wakeup(struct tp_sched_wakeup *ctx)
{
	return track_wakeup(ctx->pid);
}

/* 老内核可能没有 sched_wakeup_new tracepoint；挂载失败时用户态跳过本程序并记录降级原因。 */
SEC("tracepoint/sched/sched_wakeup_new")
int tp_wakeup_new(struct tp_sched_wakeup *ctx)
{
	return track_wakeup(ctx->pid);
}

SEC("tracepoint/sched/sched_switch")
int tp_switch(struct tp_sched_switch *ctx)
{
	struct cpu_counters *c = counters();
	struct runq_start *e;
	struct cpu_hist *h;
	struct proc_stat *ps;
	__u64 now, delta;
	__u32 next, tgid, slot;

	if (c) {
		c->switches++;
		if (ctx->prev_state == 0)
			c->switches_preempt++; /* 仍可运行：被抢占（非自愿切换） */
		else
			c->switches_voluntary++;
	}

	next = (__u32)ctx->next_pid;
	if (!next)
		return 0;
	e = bpf_map_lookup_elem(&runq_start, &next);
	if (!e)
		return 0;
	now = bpf_ktime_get_ns();
	delta = now - e->ts;
	tgid = e->tgid;
	bpf_map_delete_elem(&runq_start, &next);

	/* 全局 log2 直方图。 */
	slot = sensor_log2_slot(delta, SENSOR_MAX_SLOTS);
	h = hist();
	if (h)
		h->slots[slot]++;

	/* 进程级聚合（LRU 满/淘汰时静默影响归因，不影响全局）。 */
	ps = bpf_map_lookup_elem(&runq_proc, &tgid);
	if (!ps) {
		struct proc_stat zero;
		__builtin_memset(&zero, 0, sizeof(zero));
		__builtin_memcpy(zero.comm, ctx->next_comm, sizeof(zero.comm));
		if (bpf_map_update_elem(&runq_proc, &tgid, &zero, BPF_NOEXIST) == 0)
			ps = bpf_map_lookup_elem(&runq_proc, &tgid);
	}
	if (ps) {
		ps->slots[slot]++;
		ps->wait_ns += delta;
		ps->wait_count++;
	}
	return 0;
}

/* 老内核可能没有 sched_migrate_task tracepoint；缺失时仅迁移计数为 0。 */
SEC("tracepoint/sched/sched_migrate_task")
int tp_migrate(struct tp_sched_migrate *ctx)
{
	struct cpu_counters *c = counters();
	if (c)
		c->migrations++;
	return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int tp_fork(struct tp_sched_fork *ctx)
{
	__u32 child = (__u32)ctx->child_pid;
	__u32 parent = (__u32)ctx->parent_pid;
	__u32 *pt = bpf_map_lookup_elem(&pid_tgid, &parent);
	__u32 tgid = pt ? *pt : parent;

	if (child)
		bpf_map_update_elem(&pid_tgid, &child, &tgid, BPF_ANY);
	return 0;
}

/* 进程/线程退出时回收 pid 级条目，防止 runq_start / pid_tgid 随 fork 风暴泄漏。 */
SEC("tracepoint/sched/sched_process_exit")
int tp_exit(struct tp_sched_exit *ctx)
{
	__u32 pid = (__u32)ctx->pid;

	if (!pid)
		return 0;
	bpf_map_delete_elem(&pid_tgid, &pid);
	bpf_map_delete_elem(&runq_start, &pid);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
