// SPDX-License-Identifier: GPL-2.0
/*
 * offcpu_kern.c — Off-CPU 时间观测探针（manage-agent#16，Off-CPU 部分）。
 *
 * 挂载点：sched:sched_switch（经典 tracepoint，无 BTF 依赖）。
 *
 * 语义：prev_state != 0（任务真正让出 CPU 进入睡眠/等待，而非被抢占）记为
 * 切出时刻；同任务切换回来时计算 off-cpu 时长。被抢占（prev_state == 0）
 * 不计入 off-cpu（任务仍可运行）——这正是「锁等待/IO 等待/内存回收等待」
 * 与「排队延迟」的区分线（后者由 #10 runqlat 覆盖）。
 *
 * 聚合：全局 ns log2 直方图（仅超阈值样本）+ 进程级 {count, total_ns,
 * max_ns}（LRU 4096）；阈值（默认 10ms，用户态写入）以下的快速切换不产生
 * 聚合写入（高频切换零成本）。
 *
 * 内核阻塞栈（锁/IO 等待原因区分）需要 BTF + stack trace 支持，本版本不
 * 实现（README 诚实说明）；输出为进程级 Off-CPU Top-K。
 */
#include <bpf/sensor_bpf.h>

#define SENSOR_MAX_SLOTS 32

/* trace_event_raw_sched_switch（与 sched 探针同布局）。 */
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

/* pid → 切出时刻（ts=0 表示无未配对切出）。 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, __u64);
} offcpu_start SEC(".maps");

struct offcpu_hist {
	__u64 slots[SENSOR_MAX_SLOTS];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct offcpu_hist);
} offcpu_hist SEC(".maps");

struct offcpu_proc {
	char comm[16];
	__u64 count;
	__u64 total_ns;
	__u64 max_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct offcpu_proc);
} offcpu_proc SEC(".maps");

struct offcpu_counters {
	__u64 switch_out;     /* 真切出（非抢占）次数 */
	__u64 switch_in;      /* 切入次数 */
	__u64 in_no_start;    /* 切入无配对切出 */
	__u64 start_full;     /* offcpu_start 满丢失 */
	__u64 counted;        /* 超阈值计入聚合的次数 */
	__u64 preempt;        /* 被抢占（不计 off-cpu）次数 */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct offcpu_counters);
} offcpu_counters SEC(".maps");

/* 配置：key0 = off-cpu 计入阈值（纳秒），用户态加载后写入。 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} offcpu_config SEC(".maps");

static __always_inline struct offcpu_counters *counters(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&offcpu_counters, &key);
}

SEC("tracepoint/sched/sched_switch")
int tp_switch(struct tp_sched_switch *ctx)
{
	struct offcpu_counters *c = counters();
	__u64 now = bpf_ktime_get_ns();
	__u32 prev = (__u32)ctx->prev_pid;
	__u32 next = (__u32)ctx->next_pid;

	/* 切出：真切出（prev_state != 0）才记时刻；被抢占仅计数。 */
	if (prev && prev != next) {
		if (ctx->prev_state == 0) {
			if (c)
				c->preempt++;
		} else {
			if (c)
				c->switch_out++;
			if (bpf_map_update_elem(&offcpu_start, &prev, &now, BPF_ANY) != 0 && c)
				c->start_full++;
		}
	}

	/* 切入：与切出配对计算 off-cpu 时长。 */
	if (!next)
		return 0;
	if (c)
		c->switch_in++;
	__u64 *start = bpf_map_lookup_elem(&offcpu_start, &next);
	if (!start || *start == 0) {
		if (c)
			c->in_no_start++;
		return 0;
	}
	__u64 delta = now - *start;
	*start = 0;

	__u32 key0 = 0;
	__u64 *threshold = bpf_map_lookup_elem(&offcpu_config, &key0);
	__u64 th = threshold ? *threshold : 10000000ull; /* 默认 10ms */
	if (delta < th)
		return 0;
	if (c)
		c->counted++;

	__u32 hkey = 0;
	struct offcpu_hist *h = bpf_map_lookup_elem(&offcpu_hist, &hkey);
	if (h)
		h->slots[sensor_log2_slot((__u32)(delta / 1000), SENSOR_MAX_SLOTS)]++;

	struct offcpu_proc *p = bpf_map_lookup_elem(&offcpu_proc, &next);
	if (!p) {
		struct offcpu_proc zero;
		__builtin_memset(&zero, 0, sizeof(zero));
		__builtin_memcpy(zero.comm, ctx->next_comm, sizeof(zero.comm));
		if (bpf_map_update_elem(&offcpu_proc, &next, &zero, BPF_NOEXIST) == 0)
			p = bpf_map_lookup_elem(&offcpu_proc, &next);
	}
	if (p) {
		p->count++;
		p->total_ns += delta;
		if (delta > p->max_ns)
			p->max_ns = delta;
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
