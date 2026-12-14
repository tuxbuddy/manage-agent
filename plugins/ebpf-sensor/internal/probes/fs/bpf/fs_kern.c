// SPDX-License-Identifier: GPL-2.0
/*
 * fs_kern.c — 文件系统错误探针（manage-agent#44）的 BPF 侧实现。
 *
 * 挂载点：ext4:ext4_error 经典 tracepoint（无 BTF 依赖，4.19+ 可运行）。
 *
 * 选点依据（内核源码逐版本核对，include/trace/events/ext4.h v4.19–v6.12）：
 *   - ext4_error 的 TP_PROTO(struct super_block *sb, const char *function,
 *     unsigned int line) 与 TP_STRUCT__entry{dev_t dev; const char *function;
 *     unsigned line} 全版本一致 → 手工 ctx 结构安全；
 *   - 内核里**不存在** ext4_warning / ext4_journal_abort tracepoint（#44 建议
 *     方案中的这两项是笔误）：warning 走 s_warning_count（无 tracepoint 可挂），
 *     journal abort 最终经 ext4_handle_error → ext4_error 同一路径触发，
 *     本探针即覆盖；xfs/f2fs 等其它 fs 的等价 tracepoint 留待后续
 *     （payload 布局各 fs 不同，不在本探针范围内猜测）。
 *
 * 数据面：
 *   - fs_err_devs（PERCPU_HASH，64 设备上限）：按设备错误计数，用户态
 *     按窗口读取清零；
 *   - fs_err_token（LRU_HASH，与 blockio.slow 同款令牌桶：容量 5、
 *     每秒回填 1）：ext4_error 在损坏文件系统上可能高频触发，限速防风暴，
 *     被抑制的条数进 fs_counters.dropped 可观测（绝不静默）；
 *   - fs_counters（PERCPU_ARRAY）：errors（全部）/ emitted（明细事件）/
 *     dropped（令牌桶抑制 + ringbuf 满）。
 *
 * 明细事件 fs_error_event：{ts_ns, dev, line, function[32], comm[16], tgid}。
 * function 是 TP_fast_assign 落进 entry 的内核 .rodata __func__ 指针，
 * bpf_probe_read 读取，读失败留空（绝不猜内容）；comm/tgid 取触发错误的
 * 当前任务（journal abort 时为 kjournald，同样是有用信号；tgid 供 #61
 * 容器富化按 pid 关联，取不到时为 0 → 用户态未解析、不合入容器标签）。
 */
#include <bpf/sensor_bpf.h>

/* ext4:ext4_error entry（4.19–6.12 稳定；见头注释核对结论）：
 * ent(0..7) dev(8..11) pad(12..15) function(16..23) line(24..27) __data(28)
 * sizeof = 32。 */
struct tp_ext4_error {
	__u64 _ent;
	__u32 dev;
	__u32 _pad0;
	__u64 function;
	__u32 line;
	__u32 _pad1;
};

/* 明细事件（ringbuf/perfbuf 载荷；bpf2go 生成 Go 镜像 fsErrorEvent）。
 * tgid 取触发错误的当前任务（#61 容器富化的 pid 抓手）：ext4_error 在
 * 报错任务上下文触发（写入路径 / kjournald），与 comm 同源同义。 */
struct fs_error_event {
	__u64 ts_ns;
	__u32 dev;
	__u32 line;
	char function[32];
	char comm[16];
	__u32 tgid;
};

/* ---- map ---- */

/* 每设备（dev_t）每 CPU 错误计数；用户态窗口读取后清零。 */
struct fs_dev_err {
	__u64 errors;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, struct fs_dev_err);
} fs_err_devs SEC(".maps");

/* 每设备明细事件令牌桶（LRU 上限 64 设备，语义同 blockio slow_token）。 */
struct fs_token {
	__u32 tokens;
	__u64 last_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, struct fs_token);
} fs_err_token SEC(".maps");

/* 每 CPU 计数器。 */
struct fs_counters {
	__u64 errors;  /* 全部 ext4_error（含被限速未发明细的） */
	__u64 emitted; /* 明细事件实际发出数 */
	__u64 dropped; /* 令牌桶抑制 + ringbuf 满（显式可观测） */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct fs_counters);
} fs_counters SEC(".maps");

SENSOR_DEFINE_EVENTS(events, 4096);

SEC("tracepoint/ext4/ext4_error")
int tp_ext4_error(struct tp_ext4_error *ctx)
{
	__u32 key = 0;
	struct fs_counters *c = bpf_map_lookup_elem(&fs_counters, &key);
	if (c)
		c->errors++;

	/* 设备键先落栈上局部（ctx 派生指针不能直接当 helper key）。 */
	__u32 dev = ctx->dev;
	struct fs_dev_err *d = bpf_map_lookup_elem(&fs_err_devs, &dev);
	if (!d) {
		struct fs_dev_err zero;
		__builtin_memset(&zero, 0, sizeof(zero));
		if (bpf_map_update_elem(&fs_err_devs, &dev, &zero, BPF_NOEXIST) == 0)
			d = bpf_map_lookup_elem(&fs_err_devs, &dev);
	}
	if (d)
		d->errors++;

	/* 明细事件：每设备令牌桶限速（容量 5、每秒回填 1）。 */
	__u64 now = bpf_ktime_get_ns();
	struct fs_token *t = bpf_map_lookup_elem(&fs_err_token, &dev);
	if (!t) {
		struct fs_token init = { .tokens = 5, .last_ns = now };
		bpf_map_update_elem(&fs_err_token, &dev, &init, BPF_ANY);
		t = bpf_map_lookup_elem(&fs_err_token, &dev);
	}
	if (!t)
		return 0;
	if (now > t->last_ns) {
		__u64 refill = (now - t->last_ns) / 1000000000ull; /* 每秒回填 1 */
		if (refill > 0) {
			t->tokens = t->tokens + (__u32)(refill > 5 ? 5 : refill);
			if (t->tokens > 5)
				t->tokens = 5;
			t->last_ns = now;
		}
	}
	if (t->tokens == 0) {
		if (c)
			c->dropped++;
		return 0;
	}
	t->tokens--;

	struct fs_error_event evt = {
		.ts_ns = now,
		.dev = dev,
		.line = ctx->line,
		/* 触发错误的当前任务 tgid（#61 容器富化）；读不到时为 0 → 未解析。 */
		.tgid = (__u32)(bpf_get_current_pid_tgid() >> 32),
	};
	/* function 是内核静态字符串 __func__ 指针（非空由调用方保证）；
	 * 读失败/为空时保持零值，用户态如实报空串，绝不猜内容。 */
	if (ctx->function)
		bpf_probe_read(&evt.function, sizeof(evt.function),
			       (const void *)ctx->function);
	bpf_get_current_comm(evt.comm, sizeof(evt.comm));
	if (SENSOR_EMIT_EVENT(ctx, events, &evt, sizeof(evt)) == 0) {
		if (c)
			c->emitted++;
	} else if (c) {
		c->dropped++;
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
