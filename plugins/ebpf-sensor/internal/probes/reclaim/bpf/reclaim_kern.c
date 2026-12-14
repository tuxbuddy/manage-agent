// SPDX-License-Identifier: GPL-2.0
/*
 * reclaim_kern.c — 直接内存回收与内核丢包位置探针（manage-agent#22）的 BPF 侧实现。
 *
 * 挂载点（经典 tracepoint，无 BTF 依赖）：
 *   - vmscan:mm_vmscan_direct_reclaim_begin / _end（节点级全局回收）
 *   - vmscan:mm_vmscan_memcg_reclaim_begin / _end（memcg 限额路径，#63 实证）
 *   - skb:kfree_skb（<5.17 内核必须挂 legacy 形态，见 tp_kfree_skb_legacy 注释）
 *
 * 为什么两条 vmscan 入口都要挂（#63 实测，kind + 7.0.14-linuxkit）：
 * 用 `--memory 64m` 容器打满限额时 `mm_vmscan_direct_reclaim_begin` 计数为 0，
 * 真正发射的是 `mm_vmscan_memcg_reclaim_begin`（同窗口 107 次）——只挂
 * direct 入口，真实 K8s 上「pod 内存限额 → 直接回收」的富化入口就是空的。
 * 两者 begin/end 的 entry 布局完全一致（order@8 / gfp_flags@16、
 * nr_reclaimed@8），共用同一套配对逻辑；memcg 侧的 begin 次数单独计进
 * counters.memcg_begins，user 空间据此给出窗口的路径拆分（direct/memcg/mixed）。
 *
 * ---- Direct Reclaim 配对 ----
 * begin 侧只取进程上下文（pid/tgid/comm），不读 tracepoint 专有字段
 * （order/may_writepage/gfp_flags/nid 等字段在 4.19→6.x 间多次增删，
 * 回避布局漂移）；end 侧同样不读 latency 字段，延迟由 begin 时间戳自行
 * 计算（微秒），因此两个 tracepoint 的 entry 布局变化都不影响本探针。
 *
 * 配对键为 pid（线程级）：同进程多线程并发回收时按线程正确配对；
 * tgid 记录在 value 里供进程级 Top-K 聚合。begin 无对应 end（信号中断、
 * 异常路径）的残留由用户态按 TTL 清扫（2×窗口），并计数可观测。
 *
 * ---- kfree_skb ----
 * entry 布局（字段只增不改位）：
 *   ent(8) skbaddr(8) location(16) protocol(2) [+ pad2 + reason(4)，≥5.17]
 *   - location：丢弃调用点地址（<5.17 的唯一归因来源，用户态经 kallsyms
 *     符号化）；
 *   - reason：skb_drop_reason 枚举（内核 ≥5.17 才存在）。数值 → 名称映射由
 *     用户态从 tracefs format 文件的 __print_symbolic 表提取（内核自述，
 *     零伪造），本文件只上报数值。
 *
 * <5.17 上挂载读 reason 的程序会被内核 EACCES 拒绝（挂载期校验
 * max_ctx_offset ≤ trace_event_get_offsets，老内核该值为 26），因此
 * 程序分两组形态：现代（tp_kfree_skb / tp_kfree_skb_dev，读 reason）与
 * legacy（tp_kfree_skb_legacy / tp_kfree_skb_dev_legacy，不读 reason），
 * 由用户态按内核版本选择挂载，见 tp_kfree_skb_legacy 处详细说明。
 *
 * 设备归因（skb->dev->ifindex / dev->name）依赖 BTF CO-RE：独立程序
 * tp_kfree_skb_dev，BTF 缺失时用户态回退挂载 tp_kfree_skb（无设备维度），
 * 聚合退化为 reason/call-site 维度。
 *
 * 高频丢包限速：全部聚合在内核 map 完成（per-CPU 计数），不逐包发事件；
 * reason/call-site/device 维度 map 均有界（超限计入 *_full 计数）。
 */
#include <bpf/sensor_bpf.h>

#define SENSOR_MAX_SLOTS 32

/* kfree_skb 的 skb->dev 读取（仅 tp_kfree_skb_dev 使用）。
 *
 * 两个结构体名必须与内核 BTF 类型名逐字一致（net_device / sk_buff）：
 * CO-RE 目标类型按本地类型名在 vmlinux BTF 里查，起别名（如 sk_buff_min）会查不到，
 * 整组重定位被打成 poison（invalid func unknown#0xbad2310），验证器拒载。
 * 字段顺序无关，偏移由 CO-RE 修正；只声明被访问到的字段。 */
struct net_device {
	char name[16];
	int ifindex;
};

struct sk_buff {
	union {
		struct {
			void *_next;
			void *_prev;
			union {
				struct net_device *dev;
				unsigned long _dev_scratch;
			};
		};
		void *_rbnode;
		void *_list;
	};
};

/* ---- tracepoint ctx ---- */

/* vmscan begin/end：不读专有字段（见文件头说明）。 */
struct tp_reclaim_begin {
	__u64 _ent;
};

struct tp_reclaim_end {
	__u64 _ent;
};

/* skb:kfree_skb：4.19–6.x 布局稳定（见文件头说明）。 */
struct tp_kfree_skb {
	__u64 _ent;
	__u64 skbaddr;
	__u64 location;
	__u16 protocol;
	__u32 reason;
};

/* ---- map：direct reclaim ---- */

/* pid → begin 快照。普通 HASH：写失败可计数；孤儿由用户态 TTL 清扫。 */
struct reclaim_start {
	__u64 ts;
	__u32 tgid;
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, struct reclaim_start);
} reclaim_start SEC(".maps");

/* 进程级聚合：tgid → {slots, 累计 us, 次数, comm}。LRU 上限 4096。 */
struct reclaim_proc {
	__u64 slots[SENSOR_MAX_SLOTS];
	__u64 total_us;
	__u64 count;
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct reclaim_proc);
} reclaim_proc SEC(".maps");

/* 全局（每 CPU）log2 直方图：单位微秒。 */
struct reclaim_hist {
	__u64 slots[SENSOR_MAX_SLOTS];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct reclaim_hist);
} reclaim_hist SEC(".maps");

struct reclaim_counters {
	__u64 begins;       /* begin 事件数 */
	__u64 ends;         /* end 事件数（成功配对） */
	__u64 ends_no_begin;/* end 时找不到 begin 快照 */
	__u64 start_full;   /* reclaim_start 满导致的 begin 丢失 */
	/* memcg 限额路径的 begin 数（#63）：6.8+ 实测 pod 命中 --memory 限时
	 * mm_vmscan_direct_reclaim_begin 计数为 0，真正发射的是
	 * mm_vmscan_memcg_reclaim_begin——两者互斥，本计数给出窗口内的路径拆分。 */
	__u64 memcg_begins;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct reclaim_counters);
} reclaim_counters SEC(".maps");

/* ---- map：kfree_skb ---- */

/* reason 枚举值 → 次数（有界 128；枚举上限远小于此）。 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 128);
	__type(key, __u32);
	__type(value, __u64);
} drop_reason SEC(".maps");

/* (reason, ifindex) → 次数：每 reason 的设备分布（仅 tp_kfree_skb_dev 写）。 */
struct drop_dev_key {
	__u32 reason;
	__u32 ifindex;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 256);
	__type(key, struct drop_dev_key);
	__type(value, __u64);
} drop_dev SEC(".maps");

/* 调用点地址 → 次数（LRU 256：高频丢包时基数有界，Top-K 保留热地址）。 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);
	__type(value, __u64);
} drop_site SEC(".maps");

/* ifindex → 次数（有界 64；独立于 reason 维度，供设备 Top）。 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u64);
} drop_ifindex SEC(".maps");

struct skb_counters {
	__u64 drops;        /* kfree_skb 总数 */
	__u64 reason_full;  /* drop_reason map 满丢弃 */
	__u64 dev_full;     /* drop_dev/drop_ifindex 满丢弃 */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct skb_counters);
} skb_counters SEC(".maps");

/* ---- 帮助 ---- */

static __always_inline struct reclaim_counters *reclaim_cnt(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&reclaim_counters, &key);
}

static __always_inline struct skb_counters *skb_cnt(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&skb_counters, &key);
}

static __always_inline void bump(__u64 *dst, __u64 v)
{
	*dst += v;
}

/* percpu-hash 计数器 +1（不存在则初始化；满则返回 -1 由调用方计数）。 */
static __always_inline int bump_percpu_hash(void *map, const void *key)
{
	__u64 *v = bpf_map_lookup_elem(map, key);
	if (v) {
		bump(v, 1);
		return 0;
	}
	__u64 zero = 1;
	return bpf_map_update_elem(map, key, &zero, BPF_NOEXIST);
}

/* ---- 程序：direct reclaim ---- */

/* reclaim_begin 是 direct 与 memcg 两条回收路径共用的 begin 逻辑（两者
 * 语义相同：分配上下文里的同步回收，按 pid 配对）；scope 只用于把 memcg
 * 限额路径的次数单独计出来（#63）。 */
static __always_inline int reclaim_begin(__u8 scope)
{
	struct reclaim_counters *c = reclaim_cnt();
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 pid = (__u32)pid_tgid;         /* 线程级：正确处理并发回收 */
	__u32 tgid = (__u32)(pid_tgid >> 32);

	if (!pid)
		return 0;
	if (c) {
		c->begins++;
		if (scope)
			c->memcg_begins++;
	}

	struct reclaim_start s;
	__builtin_memset(&s, 0, sizeof(s));
	s.ts = bpf_ktime_get_ns();
	s.tgid = tgid;
	bpf_get_current_comm(s.comm, sizeof(s.comm));
	if (bpf_map_update_elem(&reclaim_start, &pid, &s, BPF_ANY) != 0 && c)
		c->start_full++;
	return 0;
}

SEC("tracepoint/vmscan/mm_vmscan_direct_reclaim_begin")
int tp_reclaim_begin(struct tp_reclaim_begin *ctx)
{
	return reclaim_begin(0);
}

/* memcg 限额路径（#63 实证）：kind 同为直接回收，但入口 tracepoint 不同——
 * 6.8 + --memory 容器实测 mm_vmscan_direct_reclaim_begin 计数 0、
 * mm_vmscan_memcg_reclaim_begin 计数 107。不挂它，真实 K8s 上
 * 「pod 内存限额 → 直接回收」的富化入口就是空的。可选挂载：内核没有该
 * tracepoint 时 user 空间降级说明，direct 路径照常工作。 */
SEC("tracepoint/vmscan/mm_vmscan_memcg_reclaim_begin")
int tp_reclaim_begin_memcg(struct tp_reclaim_begin *ctx)
{
	return reclaim_begin(1);
}

/* reclaim_end 与路径无关：scope 在 begin 侧已计数，这里只做配对与聚合。 */
static __always_inline int reclaim_end(void)
{
	struct reclaim_counters *c = reclaim_cnt();
	__u32 pid = (__u32)bpf_get_current_pid_tgid();

	struct reclaim_start *s = bpf_map_lookup_elem(&reclaim_start, &pid);
	if (!s) {
		if (c)
			c->ends_no_begin++;
		return 0;
	}
	__u64 now = bpf_ktime_get_ns();
	__u32 delta_us = (__u32)((now - s->ts) / 1000);
	__u32 tgid = s->tgid;
	char comm[16];
	__builtin_memcpy(comm, s->comm, sizeof(comm));
	bpf_map_delete_elem(&reclaim_start, &pid);

	if (c)
		c->ends++;

	__u32 slot = sensor_log2_slot(delta_us, SENSOR_MAX_SLOTS);
	__u32 key0 = 0;
	struct reclaim_hist *h = bpf_map_lookup_elem(&reclaim_hist, &key0);
	if (h)
		h->slots[slot]++;

	struct reclaim_proc *p = bpf_map_lookup_elem(&reclaim_proc, &tgid);
	if (!p) {
		struct reclaim_proc zero;
		__builtin_memset(&zero, 0, sizeof(zero));
		__builtin_memcpy(zero.comm, comm, sizeof(comm));
		if (bpf_map_update_elem(&reclaim_proc, &tgid, &zero, BPF_NOEXIST) == 0)
			p = bpf_map_lookup_elem(&reclaim_proc, &tgid);
	}
	if (p) {
		p->slots[slot]++;
		p->total_us += delta_us;
		p->count++;
	}
	return 0;
}

SEC("tracepoint/vmscan/mm_vmscan_direct_reclaim_end")
int tp_reclaim_end(struct tp_reclaim_end *ctx)
{
	return reclaim_end();
}

SEC("tracepoint/vmscan/mm_vmscan_memcg_reclaim_end")
int tp_reclaim_end_memcg(struct tp_reclaim_end *ctx)
{
	return reclaim_end();
}

/* ---- 程序：kfree_skb ---- */

static __always_inline int record_drop_common(__u32 reason, __u64 location)
{
	struct skb_counters *c = skb_cnt();
	if (c)
		c->drops++;

	if (bump_percpu_hash(&drop_reason, &reason) != 0 && c)
		c->reason_full++;

	__u64 *site = bpf_map_lookup_elem(&drop_site, &location);
	if (site) {
		bump(site, 1);
	} else {
		__u64 one = 1;
		bpf_map_update_elem(&drop_site, &location, &one, BPF_ANY);
	}
	return 0;
}

/* 设备维度归因（dev 两形态共用）：skb 地址由调用方从 ctx 取出后传入，
 * reason 由调用方决定（legacy 形态传 0，绝不读 ctx->reason）。 */
static __always_inline void record_drop_dev(__u32 reason, __u64 location,
					    struct sk_buff *skb)
{
	struct skb_counters *c = skb_cnt();

	record_drop_common(reason, location);

	if (!skb)
		return;
	struct net_device *dev = BPF_CORE_READ(skb, dev);
	if (!dev)
		return;
	__u32 ifindex = BPF_CORE_READ(dev, ifindex);

	if (bump_percpu_hash(&drop_ifindex, &ifindex) != 0 && c)
		c->dev_full++;

	struct drop_dev_key dk = { .reason = reason, .ifindex = ifindex };
	if (bump_percpu_hash(&drop_dev, &dk) != 0 && c)
		c->dev_full++;
}

/* 无设备维度版本（内核 ≥5.17）：读 reason 字段，用户态按 reason 归因。 */
SEC("tracepoint/skb/kfree_skb")
int tp_kfree_skb(struct tp_kfree_skb *ctx)
{
	return record_drop_common(ctx->reason, ctx->location);
}

/* 带设备维度版本（内核 ≥5.17）：需要 BTF（CO-RE 读取 skb->dev）。 */
SEC("tracepoint/skb/kfree_skb")
int tp_kfree_skb_dev(struct tp_kfree_skb *ctx)
{
	record_drop_dev(ctx->reason, ctx->location, (struct sk_buff *)ctx->skbaddr);
	return 0;
}

/* ---- legacy 形态（内核 <5.17，用户态按内核版本选择挂载）----
 *
 * <5.17 的 skb:kfree_skb 事件没有 reason 字段：最后一个 trace 字段
 * protocol 止于 offset 26，即 trace_event_get_offsets() == 26。内核在
 * PERF_EVENT_IOC_SET_BPF 挂载期校验
 *   prog->aux->max_ctx_offset <= trace_event_get_offsets(event)，
 * 读 ctx->reason(28..32) 使 max_ctx_offset=32 > 26 → 返回 -EACCES
 * （用户态看到 "setting perf event bpf program: permission denied"，
 * Debian 5.10 QEMU 矩阵实证）。注意加载期不查这条——tp_prog_is_valid_access
 * 只按 PERF_MAX_TRACE_SIZE(128) 放行，所以错误出现在挂载而非加载，
 * 也与同探针 vmscan 等不读 ctx 专有字段的程序（max_ctx_offset=0）无关。
 *
 * legacy 形态只读 location(16..24，4.19→6.x 稳定) 做调用点归因，
 * reason 固定 0——用户态 legacy 模式本就标注 unsupported，绝不伪造原因名。 */
SEC("tracepoint/skb/kfree_skb")
int tp_kfree_skb_legacy(struct tp_kfree_skb *ctx)
{
	return record_drop_common(0, ctx->location);
}

/* legacy + 设备维度（<5.17 且有 BTF）：同样不读 ctx->reason。 */
SEC("tracepoint/skb/kfree_skb")
int tp_kfree_skb_dev_legacy(struct tp_kfree_skb *ctx)
{
	record_drop_dev(0, ctx->location, (struct sk_buff *)ctx->skbaddr);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
