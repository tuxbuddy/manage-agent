// SPDX-License-Identifier: GPL-2.0
/*
 * oom_kern.c — OOM Kill 与进程生命周期事件探针（manage-agent#13）的 BPF 侧实现。
 *
 * 挂载点：
 *   - oom/mark_victim（经典 tracepoint，4.19–6.6 entry 仅含 int pid，稳定）：
 *     捕获被杀进程 pid + 触发者（当前上下文）pid/comm/cgroup_id；
 *   - tp_btf/sched_process_exit（需 BTF，≥5.5）：CORE 读 task_struct.exit_code，
 *     异常退出（信号终止或非零退出码）逐条上报，正常退出只聚合计数；
 *     挂载失败时由用户态降级为经典 sched_process_exit（仅计数，无退出码）；
 *   - sched/sched_process_fork（经典）：fork 计数（高频，只聚合计数降噪）。
 *
 * 事件可靠性：OOM 与异常退出是低频高价值事件，逐条经 ringbuf 上报，
 * 由遥测管道（#8）负责 spool/补发；fork/exit 高频路径只产生 per-CPU 计数。
 *
 * 退出码语义（与 wait status 一致）：task_struct.exit_code 低 7 位为致命信号号
 * （非 0 即被信号终止），高 8 位为正常退出码；core dump 标志不在
 * task_struct.exit_code 中，内核侧恒为 0（如实标注）。
 *
 * victim 的 tgid/comm 在 mark_victim 处不可用（entry 只有 pid），由用户态在
 * 事件到达时经 /proc 短 TTL 缓存补全（enrichment=procfs 标记），不引入 BTF 依赖。
 */
#include <bpf/sensor_bpf.h>

/* 统一事件载荷：type 1 = OOM kill，2 = 异常退出。 */
struct oom_probe_event {
	__u64 ts_ns;
	__u32 type;
	__u32 pid;       /* victim pid（type2 = 退出进程 pid） */
	__u32 tgid;      /* type1 内核侧未知（0，用户态补全）；type2 = 退出进程 tgid */
	__u32 trig_pid;  /* 触发者/当前 pid（仅 type1） */
	__u32 exit_code; /* type2：task_struct.exit_code 原始值 */
	__u8 signal;     /* type2：exit_code 低 7 位 */
	__u8 core;       /* type2：恒 0（见文件头说明） */
	__u8 abnormal;
	__u8 _pad0;
	char comm[16];
	char trig_comm[16];
	__u64 cgroup_id; /* type1 = 触发上下文 cgroup id；type2 = 0 */
};

/* task_struct 最小声明（CO-RE 按名字匹配内核 BTF，字段顺序无关）。
 *
 * 结构体名必须与内核 BTF 中的类型名完全一致（task_struct）：CO-RE 目标类型
 * 是按本地类型名在 vmlinux BTF 里查的，起别名（如 task_struct_oom）会查不到
 * 目标，cilium/ebpf 把整组重定位打成 poison（invalid func unknown#0xbad2310），
 * 内核验证器直接拒载。只声明被读取的 4 个字段即可，偏移由 CO-RE 修正。 */
struct task_struct {
	__u32 exit_code;
	__u32 pid;
	__u32 tgid;
	char comm[16];
};

SENSOR_DEFINE_EVENTS(events, 16384);

/* 每 CPU 计数器。 */
struct oom_counters {
	__u64 oom_events;
	__u64 forks;
	__u64 exits;
	__u64 exits_abnormal;
	__u64 event_dropped;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct oom_counters);
} oom_counters SEC(".maps");

static __always_inline struct oom_counters *counters(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&oom_counters, &key);
}

static __always_inline void emit_event(void *ctx, struct oom_probe_event *evt)
{
	if (SENSOR_EMIT_EVENT(ctx, events, evt, sizeof(*evt)) != 0) {
		struct oom_counters *c = counters();
		if (c)
			c->event_dropped++;
	}
}

/* ---- OOM ---- */

/* oom/mark_victim：TP_PROTO(int pid)，entry 仅 pid 一个字段（偏移 8）。 */
struct tp_mark_victim {
	__u64 _ent;
	__s32 pid;
};

SEC("tracepoint/oom/mark_victim")
int tp_mark_victim(struct tp_mark_victim *ctx)
{
	struct oom_counters *c = counters();
	if (c)
		c->oom_events++;

	struct oom_probe_event evt;
	__builtin_memset(&evt, 0, sizeof(evt));
	evt.ts_ns = bpf_ktime_get_ns();
	evt.type = 1;
	evt.pid = (__u32)ctx->pid;
	evt.trig_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	bpf_get_current_comm(evt.trig_comm, sizeof(evt.trig_comm));
	evt.cgroup_id = bpf_get_current_cgroup_id();
	emit_event(ctx, &evt);
	return 0;
}

/* ---- 进程 fork / exit ---- */

/* sched/sched_process_fork（经典）：parent/child comm+pid。 */
struct tp_sched_fork {
	__u64 _ent;
	char parent_comm[16];
	__s32 parent_pid;
	char child_comm[16];
	__s32 child_pid;
};

SEC("tracepoint/sched/sched_process_fork")
int tp_fork(struct tp_sched_fork *ctx)
{
	struct oom_counters *c = counters();
	if (c)
		c->forks++;
	return 0;
}

/* sched/sched_process_exit（经典）：comm/pid/prio，无退出码（降级路径用）。 */
struct tp_sched_exit {
	__u64 _ent;
	char comm[16];
	__s32 pid;
	__s32 prio;
};

SEC("tracepoint/sched/sched_process_exit")
int tp_exit_classic(struct tp_sched_exit *ctx)
{
	struct oom_counters *c = counters();
	if (c)
		c->exits++;
	return 0;
}

/* tp_btf/sched_process_exit：TP_PROTO(struct task_struct *p)。 */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(tp_exit_btf, struct task_struct *p)
{
	struct oom_counters *c = counters();
	if (!c)
		return 0;
	c->exits++;

	__u32 raw = BPF_CORE_READ(p, exit_code);
	__u8 sig = (__u8)(raw & 0x7f);
	__u32 code = raw >> 8;
	if (sig == 0 && code == 0)
		return 0; /* 正常零退出：只计数 */
	c->exits_abnormal++;

	struct oom_probe_event evt;
	__builtin_memset(&evt, 0, sizeof(evt));
	evt.ts_ns = bpf_ktime_get_ns();
	evt.type = 2;
	evt.pid = BPF_CORE_READ(p, pid);
	evt.tgid = BPF_CORE_READ(p, tgid);
	evt.exit_code = raw;
	evt.signal = sig;
	evt.core = 0;
	evt.abnormal = 1;
	/* comm 是 char[16] 数组：取重定位后的内核地址再整体读取。 */
	bpf_probe_read_kernel(evt.comm, sizeof(evt.comm),
		__builtin_preserve_access_index(&p->comm));
	emit_event(ctx, &evt);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
