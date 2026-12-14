// SPDX-License-Identifier: GPL-2.0
/*
 * irq_kern.c — 中断/软中断耗时与进程唤醒延迟探针（manage-agent#23）的 BPF 实现。
 *
 * 挂载点（经典 tracepoint，无 BTF 依赖；布局 4.19→6.x 稳定）：
 *   - irq:irq_handler_entry / irq:irq_handler_exit
 *   - irq:softirq_entry      / irq:softirq_exit
 *   - sched:sched_wakeup     / sched:sched_switch（跨核唤醒子集，见下）
 *   - sched:sched_migrate_task（可选；缺失仅迁移计数为 0）
 *
 * 嵌套与并发（manage-agent#48 正确性审计结论，单测 pairSim 镜像验证）：
 *   - 槽位 = (CPU 隐含) × irq 号（或 vec 号），PERCPU 隔离——同 CPU 上不同
 *     irq/vec 嵌套互不干扰（A entry, B entry, B exit, A exit 各配各的）；
 *   - 同一 irq/vec 在同一 CPU 上不可能重入（硬中断处理期间该中断线被屏蔽；
 *     软中断执行期间 in_serving_softirq() 使 irq_exit 不再进 __do_softirq，
 *     同 vec 顺序执行不嵌套；共享中断线的多个 action 也是 entry/exit 顺序
 *     配对）——同槽位快速连发（entry/exit ×N）逐次精确配对；
 *   - 硬中断打断软中断走两张独立 map（irq_ts/softirq_ts），互不串扰；
 *   - exit 无 entry（attach 竞态/自嵌套覆盖）计 exits_no_start；entry 后
 *     exit 丢失时残留 ts 会被下一次 entry 覆盖（不产生负延迟）；时延上限
 *     1s，超出钳制进直方图并计 truncated++；
 *   - irq≥IRQ_MAX_SLOTS（256，GICv3 ARM64 可能超）/ vec≥32 的事件不入
 *     直方图，但 entry 侧计 out_of_range——对账差值可解释，绝不静默丢。
 *
 * 唤醒延迟（sched.wakeup_latency）与 #10 runqlat 的分工：本探针只记录
 * 「跨核唤醒」子集（target_cpu != 当前 CPU，即需要 IPI/远程入队的路径），
 * 这是 runqlat（全量入队→上核延迟）不隔离的抖动来源；同核唤醒计入
 * local_wakeups 供总量核对。
 *
 * 全部聚合在内核 per-CPU map 完成，用户态按窗口读取清零；设备名由用户态
 * 结合 /proc/interrupts 映射（内核只上报 IRQ 号），容器内不可见时保留编号。
 */
#include <bpf/sensor_bpf.h>

#define SENSOR_MAX_SLOTS 32

#define IRQ_MAX_SLOTS 256
#define SOFTIRQ_MAX_VECS 32

/* 时延上限：1s（µs 与 ns 两套；超出截断并计数）。 */
#define LAT_CAP_US 1000000ull
#define LAT_CAP_NS 1000000000ull

/* ---- tracepoint ctx ---- */

/* irq_handler_entry：ent(8) irq(4) pad(4)（name 为 __data_loc，不在内核读取）。 */
struct tp_irq_entry {
	__u64 _ent;
	__s32 irq;
	__u32 _pad0;
};

/* irq_handler_exit：ent(8) irq(4) ret(4)。 */
struct tp_irq_exit {
	__u64 _ent;
	__s32 irq;
	__s32 ret;
};

/* softirq_entry/exit：ent(8) vec(4) pad(4)。 */
struct tp_softirq {
	__u64 _ent;
	__u32 vec;
	__u32 _pad0;
};

/* sched_wakeup{,_new}：ent(8) comm[16] pid(4) prio(4) target_cpu(4)。 */
struct tp_sched_wakeup {
	__u64 _ent;
	char comm[16];
	__s32 pid;
	__s32 prio;
	__s32 target_cpu;
};

/* sched_switch：ent(8) prev_comm[16] prev_pid(4) prev_prio(4) prev_state(8,32)
 * next_comm[16](40) next_pid(56) next_prio(60)。 */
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

/* sched_migrate_task 的 ctx 是原始 trace entry——字段序**随内核变化**，
 * 不能按固定 struct 读（manage-agent#63 实证：7.0 内核为
 * comm=__data_loc@8 / pid@12 / prio@16 / orig_cpu@20 / dest_cpu@24，
 * 而按 comm[16]@8、pid@24 硬编码会把 pid 读成 dest_cpu——Top-K 全是 CPU 号、
 * comm 是乱码）。user 空间启动时解析 tracefs format 把偏移写进 mig_cfg，
 * 本程序按运行时偏移读；解析失败 valid=0 → 只计总数、不做归属（绝不猜）。 */
struct tp_sched_migrate {
	__u64 _ent;
};

struct mig_layout {
	__u32 valid;     /* 1 = 布局已由 user 空间从 tracefs format 解析并写入 */
	__u32 fixed;     /* 固定字段区字节数 = format 中 max(offset+size) */
	__u32 comm_off;  /* comm 字段偏移 */
	__u32 comm_dloc; /* 1 = __data_loc（字符串体紧跟固定字段）；0 = 内联 char[16] */
	__u32 pid_off;   /* pid 字段偏移 */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct mig_layout);
} mig_cfg SEC(".maps");

/* ---- map：中断/软中断 ---- */

/* 每 CPU 起始时间槽：irq 号 / vec 号 → ts（0 表示无未配对 entry）。 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, IRQ_MAX_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} irq_ts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SOFTIRQ_MAX_VECS);
	__type(key, __u32);
	__type(value, __u64);
} softirq_ts SEC(".maps");

/* 每 IRQ / 每 vec 聚合：µs log2 直方图 + 次数（LRU 不可用故用有界 PERCPU_HASH）。 */
struct irq_agg {
	__u64 slots[SENSOR_MAX_SLOTS];
	__u64 count;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, IRQ_MAX_SLOTS);
	__type(key, __u32);
	__type(value, struct irq_agg);
} irq_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, SOFTIRQ_MAX_VECS);
	__type(key, __u32);
	__type(value, struct irq_agg);
} softirq_stats SEC(".maps");

struct irq_counters {
	__u64 entries;
	__u64 exits;
	__u64 exits_no_start; /* exit 无配对 entry（attach 竞态/残留覆盖） */
	__u64 truncated;      /* 超过 1s 的离群值钳制计数 */
	__u64 out_of_range;   /* irq≥256/vec≥32 不入直方图（entry 侧计数，#48 对账可解释） */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct irq_counters);
} irq_counters SEC(".maps");

/* ---- map：跨核唤醒延迟 ---- */

struct wake_start {
	__u64 ts;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct wake_start);
} wake_start SEC(".maps");

struct wake_hist {
	__u64 slots[SENSOR_MAX_SLOTS];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct wake_hist);
} wake_hist SEC(".maps");

struct wake_proc_stat {
	char comm[16];
	__u64 count;
	__u64 total_ns;
	__u64 max_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct wake_proc_stat);
} wake_proc SEC(".maps");

/* ---- map：CPU 迁移 ---- */

struct mig_stat {
	__u64 count;
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct mig_stat);
} mig_proc SEC(".maps");

struct wake_counters {
	__u64 wakeups;        /* sched_wakeup 总数 */
	__u64 local_wakeups;  /* 同核唤醒（不纳入 wakeup_latency） */
	__u64 recorded;       /* 跨核唤醒记录数 */
	__u64 no_start;       /* switch 无配对唤醒记录 */
	__u64 truncated;      /* 超上限截断 */
	__u64 start_full;     /* wake_start 满丢失 */
	__u64 migrations;     /* sched_migrate_task 总数 */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct wake_counters);
} wake_counters SEC(".maps");

/* ---- 帮助 ---- */

static __always_inline struct irq_counters *irq_cnt(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&irq_counters, &key);
}

static __always_inline struct wake_counters *wake_cnt(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&wake_counters, &key);
}

/* entry 通用路径：percpu 数组槽位记录起始 ts（id 已由调用方做界内检查）。 */
static __always_inline int handler_entry(void *ts_map, __u32 id)
{
	struct irq_counters *c = irq_cnt();
	__u32 key = id;
	__u64 now = bpf_ktime_get_ns();
	bpf_map_update_elem(ts_map, &key, &now, BPF_ANY);
	if (c)
		c->entries++;
	return 0;
}

/* exit 通用路径：查起始 ts → 钳制离群值 → 直方图聚合。 */
static __always_inline int handler_exit(void *ts_map, void *stats_map, __u32 id, __u64 cap_us)
{
	struct irq_counters *c = irq_cnt();
	__u32 key = id;
	__u64 *start = bpf_map_lookup_elem(ts_map, &key);
	if (!start || *start == 0) {
		if (c)
			c->exits_no_start++;
		return 0;
	}
	__u64 now = bpf_ktime_get_ns();
	__u64 delta_us = (now - *start) / 1000;
	*start = 0;
	if (c)
		c->exits++;
	if (delta_us > cap_us) {
		if (c)
			c->truncated++;
		delta_us = cap_us;
	}
	struct irq_agg *agg = bpf_map_lookup_elem(stats_map, &key);
	if (!agg) {
		struct irq_agg zero;
		__builtin_memset(&zero, 0, sizeof(zero));
		if (bpf_map_update_elem(stats_map, &key, &zero, BPF_NOEXIST) == 0)
			agg = bpf_map_lookup_elem(stats_map, &key);
	}
	if (agg) {
		agg->slots[sensor_log2_slot(delta_us, SENSOR_MAX_SLOTS)]++;
		agg->count++;
	}
	return 0;
}

/* ---- 程序：硬中断 ---- */

SEC("tracepoint/irq/irq_handler_entry")
int tp_irq_entry(struct tp_irq_entry *ctx)
{
	if ((__u32)ctx->irq >= IRQ_MAX_SLOTS) {
		/* 覆盖范围之外：entry 侧计数（exit 侧不计，避免双计），对账可解释。 */
		struct irq_counters *c = irq_cnt();
		if (c)
			c->out_of_range++;
		return 0;
	}
	return handler_entry(&irq_ts, (__u32)ctx->irq);
}

SEC("tracepoint/irq/irq_handler_exit")
int tp_irq_exit(struct tp_irq_exit *ctx)
{
	if ((__u32)ctx->irq >= IRQ_MAX_SLOTS)
		return 0;
	return handler_exit(&irq_ts, &irq_stats, (__u32)ctx->irq, LAT_CAP_US);
}

/* ---- 程序：软中断 ---- */

SEC("tracepoint/irq/softirq_entry")
int tp_softirq_entry(struct tp_softirq *ctx)
{
	if (ctx->vec >= SOFTIRQ_MAX_VECS) {
		struct irq_counters *c = irq_cnt();
		if (c)
			c->out_of_range++;
		return 0;
	}
	return handler_entry(&softirq_ts, ctx->vec);
}

SEC("tracepoint/irq/softirq_exit")
int tp_softirq_exit(struct tp_softirq *ctx)
{
	if (ctx->vec >= SOFTIRQ_MAX_VECS)
		return 0;
	return handler_exit(&softirq_ts, &softirq_stats, ctx->vec, LAT_CAP_US);
}

/* ---- 程序：跨核唤醒延迟 ---- */

SEC("tracepoint/sched/sched_wakeup")
int tp_wakeup(struct tp_sched_wakeup *ctx)
{
	struct wake_counters *c = wake_cnt();
	__u32 pid = (__u32)ctx->pid;

	if (!pid)
		return 0;
	if (c)
		c->wakeups++;

	/* 只记录跨核唤醒（target 与唤醒所在 CPU 不同）——与 #10 runqlat 的分工。 */
	if ((__u32)ctx->target_cpu == (__u32)bpf_get_smp_processor_id()) {
		if (c)
			c->local_wakeups++;
		return 0;
	}

	struct wake_start s = {
		.ts = bpf_ktime_get_ns(),
	};
	if (bpf_map_update_elem(&wake_start, &pid, &s, BPF_ANY) != 0 && c)
		c->start_full++;
	else if (c)
		c->recorded++;
	return 0;
}

SEC("tracepoint/sched/sched_switch")
int tp_switch(struct tp_sched_switch *ctx)
{
	struct wake_counters *c = wake_cnt();
	__u32 next = (__u32)ctx->next_pid;

	if (!next)
		return 0;
	struct wake_start *s = bpf_map_lookup_elem(&wake_start, &next);
	if (!s) {
		if (c)
			c->no_start++;
		return 0;
	}
	__u64 now = bpf_ktime_get_ns();
	__u64 delta = now - s->ts;
	bpf_map_delete_elem(&wake_start, &next);

	if (delta > LAT_CAP_NS) {
		if (c)
			c->truncated++;
		delta = LAT_CAP_NS;
	}

	__u32 key0 = 0;
	struct wake_hist *h = bpf_map_lookup_elem(&wake_hist, &key0);
	if (h)
		h->slots[sensor_log2_slot(delta, SENSOR_MAX_SLOTS)]++;

	struct wake_proc_stat *p = bpf_map_lookup_elem(&wake_proc, &next);
	if (!p) {
		struct wake_proc_stat zero;
		__builtin_memset(&zero, 0, sizeof(zero));
		__builtin_memcpy(zero.comm, ctx->next_comm, sizeof(zero.comm));
		if (bpf_map_update_elem(&wake_proc, &next, &zero, BPF_NOEXIST) == 0)
			p = bpf_map_lookup_elem(&wake_proc, &next);
	}
	if (p) {
		p->count++;
		p->total_ns += delta;
		if (delta > p->max_ns)
			p->max_ns = delta;
	}
	return 0;
}

/* ---- 程序：CPU 迁移 ---- */

SEC("tracepoint/sched/sched_migrate_task")
int tp_migrate(struct tp_sched_migrate *ctx)
{
	struct wake_counters *c = wake_cnt();
	if (c)
		c->migrations++;

	__u32 k = 0;
	struct mig_layout *cfg = bpf_map_lookup_elem(&mig_cfg, &k);
	if (!cfg)
		return 0;
	/* 全部读进局部标量：verifier 对 map value 的每次加载都按未知范围
	 * 处理，直接复用 cfg->fixed 做 helper 尺寸会被拒。 */
	__u32 valid = cfg->valid;
	__u32 fixed = cfg->fixed;
	__u32 comm_off = cfg->comm_off;
	__u32 comm_dloc = cfg->comm_dloc;
	__u32 pid_off = cfg->pid_off;
	if (!valid)
		return 0; /* 布局未知：只计总数，不做归属（绝不猜） */
	if (fixed < 16 || fixed > 48)
		return 0;
	if (pid_off > 44 || fixed < pid_off + 4)
		return 0;

	/* 一次读「固定字段区 + comm 上限 16 字节」：__string 的字符串体紧跟
	 * 固定字段（data_loc 低 16 位给出偏移），TASK_COMM_LEN = 16。 */
	char buf[64];
	__builtin_memset(buf, 0, sizeof(buf));
	if (bpf_probe_read(buf, fixed + 16, ctx) != 0)
		return 0;

	__u32 pid = 0;
	__builtin_memcpy(&pid, buf + pid_off, 4);
	if (!pid)
		return 0;

	char comm[16];
	__builtin_memset(comm, 0, sizeof(comm));
	if (comm_dloc) {
		if (comm_off > 44 || fixed < comm_off + 4)
			return 0;
		__u32 loc = 0;
		__builtin_memcpy(&loc, buf + comm_off, 4);
		__u32 soff = loc & 0xffff;   /* 字符串体在 entry 内的偏移 */
		__u32 slen = loc >> 16;      /* 字符串长度 */
		if (slen > 15)
			slen = 15;
		/* 字符串体必须落在固定字段之后，且在读取窗口内（soff≤48 → +16≤64）。 */
		if (soff < fixed || soff > 48)
			return 0;
		__builtin_memcpy(comm, buf + soff, 16);
		comm[slen] = 0; /* 截到实际长度：窗口尾部可能是下一条事件的字节 */
	} else {
		if (comm_off > 32 || fixed < comm_off + 16)
			return 0;
		__builtin_memcpy(comm, buf + comm_off, 16);
	}

	__u32 tgid = pid;
	struct mig_stat *m = bpf_map_lookup_elem(&mig_proc, &tgid);
	if (!m) {
		struct mig_stat zero = { .count = 0 };
		__builtin_memcpy(zero.comm, comm, sizeof(zero.comm));
		if (bpf_map_update_elem(&mig_proc, &tgid, &zero, BPF_NOEXIST) == 0)
			m = bpf_map_lookup_elem(&mig_proc, &tgid);
	}
	if (m)
		m->count++;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
