// SPDX-License-Identifier: GPL-2.0
/*
 * vfs_kern.c — 文件系统与页缓存观测探针（manage-agent#21）的 BPF 侧实现。
 *
 * 挂载点（经典 tracepoint，无 BTF 依赖）：
 *   - syscalls:sys_enter_read   / syscalls:sys_exit_read
 *   - syscalls:sys_enter_write  / syscalls:sys_exit_write
 *   - syscalls:sys_enter_openat / syscalls:sys_exit_openat（可选）
 *   - syscalls:sys_enter_openat2/ syscalls:sys_exit_openat2（可选，内核 ≥5.6）
 *   - syscalls:sys_enter_fsync  / syscalls:sys_exit_fsync
 *   - syscalls:sys_enter_fdatasync / syscalls:sys_exit_fdatasync（可选）
 *   - exceptions:page_fault_user（可选，x86；需 error_code 字段区分 major/minor）
 *
 * 选 syscall 组而非 raw_syscalls 的原因：每个 syscall 独立事件可独立挂载，
 * 单个缺失自动降级不影响其余；老内核缺 openat2 时仅该子路径降级。
 *
 * 配对：enter 存 {ts, kind}（pid 键，任务上下文内 syscall 不嵌套），
 * exit 校验 kind 一致（信号重启等竞态计入 kind_mismatch）并计算微秒延迟。
 * 孤儿 start 由用户态 TTL 清扫（2×窗口）。
 *
 * 隐私与基数（#21 验收硬约束）：不读 fd、不读任何文件路径；
 * 只按进程（tgid/comm）与全局聚合。文件系统类型/挂载点维度需要
 * fd→file 解析，本版本不实现（见 README 诚实话）。
 *
 * Major Page Fault 语义（manage-agent#47 审计修正）：
 *   exceptions:page_fault_user 对**全部**用户缺页触发（major 与 minor 混合）。
 *   error_code 只区分 not-present/protection（bit0）与读写（bit1），major
 *   （handle_mm_fault 返回 VM_FAULT_MAJOR——本轮真正读了盘）在任何内核
 *   tracepoint 中都不可见（4.19→6.8 逐版本核对：x86 之外连页故障
 *   tracepoint 都没有；mm/filemap.c 的 tracepoint 不携带 vm_fault_t）。
 *   因此本侧只做用户缺页计数 + 进程归因（user_faults，绝不分类 major）；
 *   memory.major_fault 的唯一口径由用户态取 /proc/vmstat pgmajfault 窗口
 *   差值（与内核计数同源、跨架构一致）。本程序不读 ctx 任何字段
 *   （无需 error_code，布局与版本无关；不采集故障地址，隐私 #21）。
 */
#include <bpf/sensor_bpf.h>

#define SENSOR_MAX_SLOTS 32

/* 聚合维度 kind（与 Go 侧 vfs.go 的常量严格一致）。 */
#define VK_READ  0
#define VK_WRITE 1
#define VK_OPEN  2
#define VK_FSYNC 3
#define VK_NUM   4

/* ---- tracepoint ctx（只声明被读取/文档化字段；偏移与内核一致） ---- */

/* raw_syscalls/sys_enter：ent(8) id(4,pad) args[6](16..64)。本探针不读 args。 */
struct tp_sys_enter {
	__u64 _ent;
	__s32 id;
	__u32 _pad0;
	__u64 args[6];
};

/* raw_syscalls/sys_exit：ent(8) id(4,pad) ret(16..24)。 */
struct tp_sys_exit {
	__u64 _ent;
	__s32 id;
	__u32 _pad0;
	__s64 ret;
};

/* exceptions/page_fault_user：ent(8) address(8) ip(8) [5.9+ error_code(8)]。
 * 仅作文档参考——#47 后程序不读任何 ctx 字段（error_code 无法区分
 * major/minor，且不采集故障地址），布局/版本差异因此无关。 */
struct tp_pf_user {
	__u64 _ent;
	__u64 address;
	__u64 ip;
	__u64 error_code;
};

/* ---- map ---- */

/* pid → enter 快照。普通 HASH：写失败可计数，孤儿由用户态 TTL 清扫。 */
struct vfs_start {
	__u64 ts;
	__u32 tgid;
	__u8 kind;
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct vfs_start);
} vfs_start SEC(".maps");

/* 每维度全局聚合：slots（µs log2）、次数、字节数（仅 read/write）。 */
struct vfs_kind_agg {
	__u64 slots[SENSOR_MAX_SLOTS];
	__u64 count;
	__u64 bytes;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, VK_NUM);
	__type(key, __u32);
	__type(value, struct vfs_kind_agg);
} kind_stats SEC(".maps");

/* 进程级聚合（LRU 4096）：每维度 {次数, 累计 ns, 最大 ns} + comm。
 * 慢 fsync 以 max_ns 阈值外的事故进程聚合呈现，Top-K 归因用。 */
struct vfs_proc {
	char comm[16];
	__u64 count[VK_NUM];
	__u64 total_ns[VK_NUM];
	__u64 max_ns[VK_NUM];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct vfs_proc);
} vfs_proc SEC(".maps");

/* 慢 fsync 计数（阈值 vfs_config[0]，默认 100ms）：tgid → {count, comm}。 */
struct fsync_slow {
	__u64 count;
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 2048);
	__type(key, __u32);
	__type(value, struct fsync_slow);
} fsync_slow SEC(".maps");

/* 用户缺页进程级计数（LRU 4096）：major+minor 混合，非 major 专属（#47）。 */
struct pf_proc {
	__u64 count;
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct pf_proc);
} pf_proc SEC(".maps");

struct vfs_counters {
	__u64 begins;         /* enter 事件总数 */
	__u64 exits_no_begin; /* exit 时找不到 enter 快照 */
	__u64 kind_mismatch;  /* exit 与 enter 维度不一致（信号重启竞态） */
	__u64 start_full;     /* vfs_start 满导致的配对丢失 */
	__u64 user_faults;    /* page_fault_user 事件数：全部用户缺页（major+minor 混合，#47） */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct vfs_counters);
} vfs_counters SEC(".maps");

/* 配置：key0 = 慢 fsync 阈值（微秒），用户态加载后写入。 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} vfs_config SEC(".maps");

/* ---- 帮助 ---- */

static __always_inline struct vfs_counters *counters(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&vfs_counters, &key);
}

static __always_inline struct vfs_kind_agg *kind_agg(__u32 kind)
{
	return bpf_map_lookup_elem(&kind_stats, &kind);
}

/* enter 通用路径：记录 {ts, kind}。 */
static __always_inline int enter_common(__u8 kind)
{
	struct vfs_counters *c = counters();
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 pid = (__u32)pid_tgid;
	__u32 tgid = (__u32)(pid_tgid >> 32);

	if (!pid)
		return 0;
	if (c)
		c->begins++;

	struct vfs_start s;
	__builtin_memset(&s, 0, sizeof(s));
	s.ts = bpf_ktime_get_ns();
	s.tgid = tgid;
	s.kind = kind;
	bpf_get_current_comm(s.comm, sizeof(s.comm));
	if (bpf_map_update_elem(&vfs_start, &pid, &s, BPF_ANY) != 0 && c)
		c->start_full++;
	return 0;
}

/* 进程级聚合 +1（LRU 满时静默影响 Top-K，不影响全局）。 */
static __always_inline void proc_bump(__u32 tgid, const char comm[16], __u8 kind, __u64 delta_ns)
{
	struct vfs_proc *p = bpf_map_lookup_elem(&vfs_proc, &tgid);
	if (!p) {
		struct vfs_proc zero;
		__builtin_memset(&zero, 0, sizeof(zero));
		__builtin_memcpy(zero.comm, comm, sizeof(zero.comm));
		if (bpf_map_update_elem(&vfs_proc, &tgid, &zero, BPF_NOEXIST) == 0)
			p = bpf_map_lookup_elem(&vfs_proc, &tgid);
	}
	if (!p)
		return;
	p->count[kind]++;
	p->total_ns[kind] += delta_ns;
	if (delta_ns > p->max_ns[kind])
		p->max_ns[kind] = delta_ns;
}

/* exit 通用路径：kind 校验 → 延迟直方图/字节数 → 进程聚合 → 慢 fsync 计数。 */
static __always_inline int exit_common(__u8 kind, __s64 ret)
{
	struct vfs_counters *c = counters();
	__u32 pid = (__u32)bpf_get_current_pid_tgid();

	struct vfs_start *s = bpf_map_lookup_elem(&vfs_start, &pid);
	if (!s) {
		if (c)
			c->exits_no_begin++;
		return 0;
	}
	if (s->kind != kind) {
		if (c)
			c->kind_mismatch++;
		return 0;
	}
	__u64 now = bpf_ktime_get_ns();
	__u64 delta_ns = now - s->ts;
	__u32 delta_us = (__u32)(delta_ns / 1000);
	__u32 tgid = s->tgid;
	char comm[16];
	__builtin_memcpy(comm, s->comm, sizeof(comm));
	bpf_map_delete_elem(&vfs_start, &pid);

	struct vfs_kind_agg *agg = kind_agg(kind);
	if (agg) {
		agg->slots[sensor_log2_slot(delta_us, SENSOR_MAX_SLOTS)]++;
		agg->count++;
		if ((kind == VK_READ || kind == VK_WRITE) && ret > 0)
			agg->bytes += (__u64)ret;
	}
	proc_bump(tgid, comm, kind, delta_ns);

	/* 慢 fsync 计数（阈值下界保护：至少 1ms 才计入）。 */
	if (kind == VK_FSYNC && delta_us >= 1000) {
		__u32 key0 = 0;
		__u32 *threshold_us = bpf_map_lookup_elem(&vfs_config, &key0);
		__u32 th = threshold_us ? *threshold_us : 100000;
		if (delta_us >= th) {
			struct fsync_slow *f = bpf_map_lookup_elem(&fsync_slow, &tgid);
			if (!f) {
				struct fsync_slow zero = { .count = 0 };
				__builtin_memcpy(zero.comm, comm, sizeof(zero.comm));
				bpf_map_update_elem(&fsync_slow, &tgid, &zero, BPF_ANY);
				f = bpf_map_lookup_elem(&fsync_slow, &tgid);
			}
			if (f)
				f->count++;
		}
	}
	return 0;
}

/* ---- 程序：syscall 配对 ---- */

SEC("tracepoint/syscalls/sys_enter_read")
int tp_read_enter(struct tp_sys_enter *ctx)  { return enter_common(VK_READ); }

SEC("tracepoint/syscalls/sys_exit_read")
int tp_read_exit(struct tp_sys_exit *ctx)    { return exit_common(VK_READ, ctx->ret); }

SEC("tracepoint/syscalls/sys_enter_write")
int tp_write_enter(struct tp_sys_enter *ctx) { return enter_common(VK_WRITE); }

SEC("tracepoint/syscalls/sys_exit_write")
int tp_write_exit(struct tp_sys_exit *ctx)   { return exit_common(VK_WRITE, ctx->ret); }

/* 老内核可能缺 openat2（<5.6）；挂载失败由用户态降级（open 仍由 openat 覆盖）。 */
SEC("tracepoint/syscalls/sys_enter_openat")
int tp_openat_enter(struct tp_sys_enter *ctx)  { return enter_common(VK_OPEN); }

SEC("tracepoint/syscalls/sys_exit_openat")
int tp_openat_exit(struct tp_sys_exit *ctx)    { return exit_common(VK_OPEN, 0); }

SEC("tracepoint/syscalls/sys_enter_openat2")
int tp_openat2_enter(struct tp_sys_enter *ctx) { return enter_common(VK_OPEN); }

SEC("tracepoint/syscalls/sys_exit_openat2")
int tp_openat2_exit(struct tp_sys_exit *ctx)   { return exit_common(VK_OPEN, 0); }

SEC("tracepoint/syscalls/sys_enter_fsync")
int tp_fsync_enter(struct tp_sys_enter *ctx)      { return enter_common(VK_FSYNC); }

SEC("tracepoint/syscalls/sys_exit_fsync")
int tp_fsync_exit(struct tp_sys_exit *ctx)        { return exit_common(VK_FSYNC, 0); }

/* 老内核可能缺 fdatasync 事件组；缺失时 fsync 维度仍覆盖。 */
SEC("tracepoint/syscalls/sys_enter_fdatasync")
int tp_fdatasync_enter(struct tp_sys_enter *ctx)  { return enter_common(VK_FSYNC); }

SEC("tracepoint/syscalls/sys_exit_fdatasync")
int tp_fdatasync_exit(struct tp_sys_exit *ctx)    { return exit_common(VK_FSYNC, 0); }

/* ---- 程序：用户缺页计数（x86 tracepoint，可选；#47 语义修正） ---- */
/*
 * 旧实现用 error_code bit1（实为 W/R 写位，连注释里的 P 位都不是）把读缺页
 * 当 major——语义双重错误。修正：不做任何 major/minor 分类（tracepoint 层
 * 根本不可区分），只计数 + 按 tgid 归因；major 口径见头注释（vmstat）。
 */
SEC("tracepoint/exceptions/page_fault_user")
int tp_page_fault_user(struct tp_pf_user *ctx)
{
	struct vfs_counters *c = counters();
	if (!c)
		return 0;
	c->user_faults++;

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	if (!tgid)
		return 0;
	struct pf_proc *p = bpf_map_lookup_elem(&pf_proc, &tgid);
	if (!p) {
		struct pf_proc zero = { .count = 0 };
		bpf_get_current_comm(zero.comm, sizeof(zero.comm));
		bpf_map_update_elem(&pf_proc, &tgid, &zero, BPF_ANY);
		p = bpf_map_lookup_elem(&pf_proc, &tgid);
	}
	if (p)
		p->count++;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
