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
 * 内核阻塞栈（#16 Off-CPU 验收项）：
 *   - 切出时对 prev 任务（此刻即 current）调 bpf_get_stackid 抓内核栈
 *     （flags=0，非 USER_STACK；bpf2go 栈图 id ∈ [0, max_entries)），
 *     连同等待类写入 offcpu_start；切入时仅超阈值样本把
 *     (pid, stackid, wait_class) 聚合进 offcpu_agg（HASH 1024，插入失败
 *     计 agg_full 如实上报）。
 *   - 等待类按 prev_state 位分类（见 classify_wait / WAIT_* 常量）：
 *     interruptible / uninterruptible / killable / frozen / stopped / other。
 *     诚实边界：prev_state 层级无法区分「锁等待 vs 磁盘 IO」——二者同为
 *     uninterruptible/killable；direct-reclaim 归因需与 reclaim 探针同窗口
 *     记录对照（用户态字段如实标注），本层绝不臆造具体原因。
 *   - SENSOR_NO_STACKS（无栈变体，栈图创建/栈游走在该内核不可用时的降级
 *     构建）下编译掉栈图与聚合代码，仅保留直方图/进程 Top-K。
 */
#include <bpf/sensor_bpf.h>

#define SENSOR_MAX_SLOTS 32

/* 内核栈深度与聚合上限（value_size/8 不得超 sysctl_perf_event_max_stack，
 * 内核默认 127；超限时栈图创建失败，用户态降级为无栈变体）。 */
#define SENSOR_STACK_DEPTH 127
#define SENSOR_STACK_ENTRIES 1024
#define SENSOR_AGG_ENTRIES 1024

/* 等待类：与用户态 waitClassNames 严格一一对应，索引 0 保留为未分类。 */
#define WAIT_UNCLASSIFIED 0
#define WAIT_INTERRUPTIBLE 1     /* TASK_INTERRUPTIBLE：可中断睡眠（超时/可中断锁） */
#define WAIT_UNINTERRUPTIBLE 2   /* TASK_UNINTERRUPTIBLE：不可中断（磁盘 IO 或内核锁，此层不可分） */
#define WAIT_KILLABLE 3          /* TASK_KILLABLE = WAKEKILL|UNINTERRUPTIBLE（含 TASK_IDLE 等） */
#define WAIT_FROZEN 4            /* TASK_FROZEN（cgroup 冻结，位见现代内核 sched.h） */
#define WAIT_STOPPED 5           /* STOPPED / TRACED / PARKED */
#define WAIT_OTHER 6             /* 其余状态（退出态等） */
#define WAIT_CLASSES 7
/* WAIT_SLOTS 是等待类直方图的物理桶数（2 的幂）。分支式边界检查
 * （if cls < WAIT_CLASSES）在 5.10/6.8 验证器上会被「先溢出后窄化」的
 * 寄存器分配击穿：clang 把 cls 溢出到栈再在分支里窄化寄存器，重载取到的
 * 是溢出时的未窄化值 → 「R2 unbounded memory access」拒载（7.0 验证器
 * 能穿透该模式，故仅老内核暴露）。掩码索引 cls&(WAIT_SLOTS-1) 对任何
 * 重载路径都恒有界（umax=7 < 8），是各内核版本都可证的形式。
 * classify_wait 只产出 0..6，第 8 桶结构性恒为 0（用户态只读前 7 桶）。 */
#define WAIT_SLOTS 8

/* 任务状态位（与现代内核 include/linux/sched.h 一致；老内核无 TASK_FROZEN
 * 位时该位不置位，分类自然落到 uninterruptible，如实即可）。 */
#define SENSOR_TASK_INTERRUPTIBLE	0x0001
#define SENSOR_TASK_UNINTERRUPTIBLE	0x0002
#define SENSOR_TASK_STOPPED		0x0004
#define SENSOR_TASK_TRACED		0x0008
#define SENSOR_TASK_PARKED		0x0040
#define SENSOR_TASK_WAKEKILL		0x0100
#define SENSOR_TASK_FROZEN		0x8000

#ifndef BPF_MAP_TYPE_STACK_TRACE
#define BPF_MAP_TYPE_STACK_TRACE 7
#endif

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

/* pid → 切出快照（ts=0 表示无未配对切出；配对后整项删除）。 */
struct offcpu_start {
	__u64 ts;
	__s64 stackid;      /* 切出时的内核栈 id；<0 = 未启用/抓取失败 */
	__u32 wait_class;   /* WAIT_* */
	__u32 _pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct offcpu_start);
} offcpu_start SEC(".maps");

#ifndef SENSOR_NO_STACKS
/* 内核栈图：key = stackid，value = 地址序列（ips[0] = 最内层帧）。 */
struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(max_entries, SENSOR_STACK_ENTRIES);
	__type(key, __u32);
	__type(value, __u64[SENSOR_STACK_DEPTH]);
} offcpu_stacks SEC(".maps");

/* 阻塞栈聚合键：按 (pid, stackid, wait_class) 聚合，全零填充保证键字节确定。 */
struct offcpu_agg_key {
	__u32 pid;
	__s32 stackid;
	__u32 wait_class;
	__u32 _pad;
};

struct offcpu_agg {
	char comm[16];
	__u64 count;
	__u64 total_ns;
	__u64 max_ns;
};

/* HASH（非 LRU）：满时插入失败可计数上报，不静默挤掉已有聚合。 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, SENSOR_AGG_ENTRIES);
	__type(key, struct offcpu_agg_key);
	__type(value, struct offcpu_agg);
} offcpu_agg SEC(".maps");
#endif /* !SENSOR_NO_STACKS */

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
	__u64 stack_ok;       /* 切出时内核栈抓取成功次数 */
	__u64 stack_err;      /* bpf_get_stackid 返回负值次数（-E2BIG 等） */
	__u64 agg_full;       /* offcpu_agg 满导致插入失败次数 */
	__u64 wait_ns[WAIT_SLOTS];  /* 按等待类的 off-cpu 纳秒（全部配对样本；桶 7 见 WAIT_SLOTS 注释） */
	__u64 wait_cnt[WAIT_SLOTS]; /* 按等待类的配对样本数 */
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

/* classify_wait 按 prev_state 位给出等待类（诚实分级，见文件头注释）。 */
static __always_inline __u32 classify_wait(__s64 state)
{
	if (state & SENSOR_TASK_FROZEN)
		return WAIT_FROZEN;
	if (state & SENSOR_TASK_INTERRUPTIBLE)
		return WAIT_INTERRUPTIBLE;
	if (state & SENSOR_TASK_UNINTERRUPTIBLE)
		return (state & SENSOR_TASK_WAKEKILL) ? WAIT_KILLABLE
						      : WAIT_UNINTERRUPTIBLE;
	if (state & (SENSOR_TASK_STOPPED | SENSOR_TASK_TRACED | SENSOR_TASK_PARKED))
		return WAIT_STOPPED;
	return WAIT_OTHER;
}

SEC("tracepoint/sched/sched_switch")
int tp_switch(struct tp_sched_switch *ctx)
{
	struct offcpu_counters *c = counters();
	__u64 now = bpf_ktime_get_ns();
	__u32 prev = (__u32)ctx->prev_pid;
	__u32 next = (__u32)ctx->next_pid;

	/* 切出：真切出（prev_state != 0）才记时刻并抓内核阻塞栈；被抢占仅计数。
	 * 此刻 current == prev，bpf_get_stackid 抓到的正是切出任务的内核栈。 */
	if (prev && prev != next) {
		if (ctx->prev_state == 0) {
			if (c)
				c->preempt++;
		} else {
			if (c)
				c->switch_out++;
			struct offcpu_start st;
			__builtin_memset(&st, 0, sizeof(st));
			st.ts = now;
			st.wait_class = classify_wait(ctx->prev_state);
			st.stackid = -1;
#ifndef SENSOR_NO_STACKS
			long id = bpf_get_stackid(ctx, &offcpu_stacks, 0);
			if (id < 0) {
				if (c)
					c->stack_err++;
			} else {
				st.stackid = id;
				if (c)
					c->stack_ok++;
			}
#endif
			if (bpf_map_update_elem(&offcpu_start, &prev, &st, BPF_ANY) != 0 && c)
				c->start_full++;
		}
	}

	/* 切入：与切出配对计算 off-cpu 时长。 */
	if (!next)
		return 0;
	if (c)
		c->switch_in++;
	struct offcpu_start *start = bpf_map_lookup_elem(&offcpu_start, &next);
	if (!start || start->ts == 0) {
		if (c)
			c->in_no_start++;
		return 0;
	}
	__u64 delta = now - start->ts;
	__u32 cls = start->wait_class;
#ifndef SENSOR_NO_STACKS
	__s64 sid = start->stackid;
#endif
	/* 配对完成即删除快照（避免 ts=0 死项；孤儿清扫只见到真切出）。 */
	bpf_map_delete_elem(&offcpu_start, &next);

	/* 掩码索引（而非分支窄化）：见 WAIT_SLOTS 注释——老内核验证器下
	 * 分支窄化 + 寄存器溢出重载会被判 unbounded。 */
	if (c) {
		__u32 wi = cls & (WAIT_SLOTS - 1);
		c->wait_ns[wi] += delta;
		c->wait_cnt[wi]++;
	}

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

#ifndef SENSOR_NO_STACKS
	/* 阻塞栈聚合：仅超阈值且栈抓取成功的样本计入（键含 pid/等待类）。 */
	if (sid >= 0) {
		struct offcpu_agg_key ak;
		struct offcpu_agg *a;
		__builtin_memset(&ak, 0, sizeof(ak));
		ak.pid = next;
		ak.stackid = (__s32)sid;
		ak.wait_class = cls;
		a = bpf_map_lookup_elem(&offcpu_agg, &ak);
		if (a) {
			a->count++;
			a->total_ns += delta;
			if (delta > a->max_ns)
				a->max_ns = delta;
		} else {
			struct offcpu_agg na;
			__builtin_memset(&na, 0, sizeof(na));
			__builtin_memcpy(na.comm, ctx->next_comm, sizeof(na.comm));
			na.count = 1;
			na.total_ns = delta;
			na.max_ns = delta;
			if (bpf_map_update_elem(&offcpu_agg, &ak, &na, BPF_NOEXIST) != 0 && c)
				c->agg_full++;
		}
	}
#endif
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
