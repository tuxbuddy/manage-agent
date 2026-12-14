// SPDX-License-Identifier: GPL-2.0
/*
 * blockio_kern.c — 块设备 IO 延迟与吞吐探针（manage-agent#11）的 BPF 侧实现。
 *
 * 挂载点：block:block_rq_issue / block:block_rq_complete 经典 tracepoint；
 * #71 三段定位补挂 block:block_bio_queue（Q）与 block:block_getrq（G）。
 *
 * 三段定位（#71，语义对齐华佗 blk_iotrace docs/reference/metrics_zh.md）：
 *   - Q = bio 进入块层（block_bio_queue，每次 bio 首次提交都触发）；
 *   - G = 为 bio 获得请求（block_getrq，每个新请求恰好一次；合并 bio 不触发）；
 *   - D = 请求下发驱动（block_rq_issue，blk_mq_start_request 无条件触发）；
 *   - C = 完成（block_rq_complete）。
 *   段定义：Q2G = G − Q（进队列→获得请求）、Q2D = D − Q（进队列→下发驱动，
 *   含 Q2G，口径与华佗 q2d 指标一致）、D2C = C − D（下发→完成）。
 *   选 block_getrq 而非 block_rq_insert 作 G：insert 在直发快路径
 *   （blk_mq_try_issue_directly / plug 直发）不触发，覆盖率随负载系统性偏置；
 *   getrq 在请求分配处无条件触发，且与 huatuo 的 G（req->start_time_ns，
 *   请求分配时刻）同点。任一时间戳缺失时对应段**跳过不计**（计数器
 *   stage_q_missing / stage_g_missing / stage_order_bad 如实上报），绝不伪造。
 *
 * 版本兼容：4.19 → 6.6 两侧 entry 布局经内核源码逐字段核对完全一致
 * （dev/sector/nr_sector/bytes/rwbs/comm 与 dev/sector/nr_sector/error/rwbs；
 * block_bio_queue/block_getrq 同为 dev/sector/nr_sector/rwbs/comm），
 * 因此走经典 tracepoint + 手工 ctx 结构，无 BTF 依赖，老内核（4.19+）可运行。
 *
 * 配对与泄漏（manage-agent#46 正确性审计修正）：
 *   - 键为 (dev, sector)。block_rq_issue/complete 的 tracepoint 载荷不含
 *     request 指针（TP_PROTO 有 rq，TP_STRUCT__entry 只落值拷贝），无法用
 *     请求身份做键；因此同扇区并发在途（rewrite / 多进程同 sector）时采用
 *     **keep-earliest**（保留最早 issue 快照，BPF_NOEXIST 语义），并把每次
 *     撞键计入 key_collisions——配对可能把后到的 complete 认给先到的 issue
 *     （完成乱序时），伙伴归属不确定，用户态据此对该窗口发 quality=degraded
 *     事件，绝不静默出错数据。
 *   - 部分完成：block_rq_complete 在 blk_update_request 的每一轮完成都会
 *     触发（同请求多发），首轮回收快照后其余轮计入 completes_no_start，
 *     直方图样本 = 每次 issue 至多一条（取首个 complete 的延迟）。
 *   - 重试/重排队：同一请求 requeue 后再次 issue 会撞键 → keep-earliest
 *     使延迟从首次 issue 起算（含重排队时间，语义为请求全生命周期），
 *     同时计入 key_collisions。
 *   - 拆分/合并：issue 前的合并不改变键；issue 后的拆分不会再发 issue，
 *     后续轮 complete 走 completes_no_start，不产生错误配对。
 *   - sched 之外新增用户态孤儿清扫（TTL 默认 5min），长时间运行 map 内存稳定。
 *
 * 慢 IO 事件：完成时延超过阈值（blk_config map 下发，默认 100ms）时经
 * ringbuf/perfbuf 上报；按设备做令牌桶限速（容量 5、每秒回填 1），
 * 磁盘卡死时事件风暴被抑制且丢弃计数可观测。
 *
 * 错误与坏盘预警（#44）：
 *   - error != 0 的完成先于配对快照处理——错误计数不依赖 issue 快照
 *     （部分完成/伙伴丢失时错误仍是坏盘信号，绝不能丢），按设备聚合
 *     dev_agg.{errors,rd_errs,wr_errs}（per-CPU，窗口由用户态清零）；
 *   - 错误完成按 1MiB 桶聚合（sector >> 11）进 err_buckets：同一 LBA
 *     区间反复出错 = 盘体劣化的确定性信号，用户态窗口求和出 top-N；
 *   - 错误明细有界采样：每 CPU 16 槽 err_samples（prandom 选槽覆盖，
 *     不增长），用户态按窗口时间过滤后上报（sector/error/dir/comm）。
 *
 * 设备方向：rwbs 首字符 'W'/'D' 记为写方向，其余（R/A/S…）记为读方向；
 * 与 bcc biostat 的判法一致。
 */
#include <bpf/sensor_bpf.h>

#define SENSOR_MAX_SLOTS 32

/* block_rq 类（issue 侧）entry：4.19–6.x 稳定
 * ent(8) dev(8) sector(16) nr_sector(24) bytes(28) rwbs[8](32) comm[16](40) */
struct tp_block_rq_issue {
	__u64 _ent;
	__u32 dev;
	__u32 _pad0;
	__u64 sector;
	__u32 nr_sector;
	__u32 bytes;
	char rwbs[8];
	char comm[16];
	__u32 _data_loc_cmd;
};

/* block_rq_completion 类 entry：4.19–6.x 稳定
 * ent(8) dev(8) sector(16) nr_sector(24) error(28) rwbs[8](32) */
struct tp_block_rq_complete {
	__u64 _ent;
	__u32 dev;
	__u32 _pad0;
	__u64 sector;
	__u32 nr_sector;
	__s32 error;
	char rwbs[8];
	__u32 _data_loc_cmd;
};

/* block_bio / block_get_rq 类 entry（#71 Q/G 时间戳）：4.19–6.x 稳定
 * ent(8) dev(8) sector(16) nr_sector(24) rwbs[8](28) comm[16](36)，共 52 字节
 * —— 注意 rwbs 紧跟 nr_sector（char 数组无对齐填充），与 block_rq 类不同。 */
struct tp_block_bio {
	__u64 _ent;
	__u32 dev;
	__u32 _pad0;
	__u64 sector;
	__u32 nr_sector;
	char rwbs[8];
	char comm[16];
};

/* 慢 IO 事件（ringbuf/perfbuf 载荷；bpf2go -type 生成 Go 镜像）。
 * contended：本次配对消费的快照曾被同扇区并发 issue 撞键（伙伴归属
 * 不确定）——用户态据此把事件标 quality=degraded，绝不静默出错数据。 */
struct blk_slow_io_event {
	__u64 ts_ns;
	__u32 dev;
	__u32 bytes;
	__u32 delta_us;
	__u32 tgid;
	__u8 dir; /* 1=写方向（含 discard） */
	__u8 contended; /* 1=撞键快照（见头注释） */
	char comm[16];
};

/* ---- map ---- */

/* (dev, sector) → issue 快照。普通 HASH：失败可计数，孤儿由用户态清扫。 */
struct rq_key {
	__u32 dev;
	__u32 _pad0;
	__u64 sector;
};

struct rq_start_val {
	__u64 q_ts;   /* block_bio_queue 时刻（Q；0=缺失） */
	__u64 g_ts;   /* block_getrq 时刻（G；0=缺失） */
	__u64 ts;     /* block_rq_issue 时刻（D；0=尚未下发） */
	__u32 dev;
	__u32 bytes;
	__u8 dir;
	__u8 contended; /* 1=该快照被同扇区并发 issue 撞过（伙伴归属不确定） */
	__u32 tgid;
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct rq_key);
	__type(value, struct rq_start_val);
} rq_start SEC(".maps");

/* Q 时间戳暂存（#71）：bio_queue 写入、getrq/issue 消费即删。
 * LRU：合并 bio（进队列后并入他请求、本键永不完成）的残留条目在压力下
 * 自动淘汰；读取时带 BIO_Q_TTL 校验——正常 bio→getrq 在同一次提交路径内
 * 微秒级完成，过期即视为缺失，绝不拿陈旧 Q 与新请求配对。
 * keep-latest：同键复用（热扇区反复写）时后到 bio 覆盖旧值，消费即删保证
 * 每个 Q 至多被一个 getrq 取用。 */
#define BIO_Q_TTL_NS (30ull * 1000000000ull)

struct bio_q_val {
	__u64 ts;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct rq_key);
	__type(value, struct bio_q_val);
} bio_q SEC(".maps");

/* 每设备（major:minor）每 CPU 聚合。errors/rd_errs/wr_errs 是 #44 的
 * 按设备错误聚合（error != 0 的完成，含无 issue 快照的完成）。
 * #71：q2g/q2d/d2c 为三段延迟 log2 直方图，size_slots 为 IO 大小分布
 * （字节 log2 桶，与用户态 histolog 同定义）——读写方向不拆分（与本探针
 * blockio.latency 同口径），map 预算公式见 README。 */
struct dev_agg {
	__u64 slots[SENSOR_MAX_SLOTS];
	__u64 q2g_slots[SENSOR_MAX_SLOTS];
	__u64 q2d_slots[SENSOR_MAX_SLOTS];
	__u64 d2c_slots[SENSOR_MAX_SLOTS];
	__u64 size_slots[SENSOR_MAX_SLOTS];
	__u64 rd_ios;
	__u64 rd_bytes;
	__u64 wr_ios;
	__u64 wr_bytes;
	__u64 errors;
	__u64 rd_errs;
	__u64 wr_errs;
};

/* 错误扇区桶键：(dev, 1MiB 桶号)——桶号 = sector >> 11。
 * 4PB 盘内桶号不回绕（2^32 × 2^11 扇区 = 2^52 字节）。 */
struct err_bucket_key {
	__u32 dev;
	__u32 bucket;
};

/* 每 CPU 16 槽错误明细采样（prandom 选槽覆盖：有界、不增长）。 */
struct err_sample {
	__u64 ts_ns;
	__u64 sector;
	__u32 dev;
	__s32 error;
	__u8 dir; /* 1=写方向（含 discard） */
	char comm[16]; /* 有 issue 快照时取发起方 comm，否则取当前任务 */
};

#define SENSOR_ERR_SAMPLES 16

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, struct dev_agg);
} dev_stats SEC(".maps");

/* dev_agg 零值模板（#71：value 增至 ~1.3KiB，放栈上会超 BPF 512B 栈限制）：
 * 常驻全零 ARRAY，新建条目时整值拷贝（只读指针做 update 源，验证器允许），
 * 绝不动态写入。 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct dev_agg);
} dev_zero SEC(".maps");

/* 慢 IO 令牌桶：dev → {剩余令牌, 上次回填时刻}。LRU 上限 64 设备。 */
struct slow_token {
	__u32 tokens;
	__u64 last_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, struct slow_token);
} slow_token SEC(".maps");

/* 错误扇区桶：PERCPU_HASH，窗口内由用户态求和后清零；上限 1024，
 * 满时计 err_bucket_dropped（显式可观测，绝不静默丢）。 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct err_bucket_key);
	__type(value, __u64);
} err_buckets SEC(".maps");

/* 错误明细采样环：PERCPU_ARRAY 16 槽，prandom 选槽覆盖（#44 有界采样）。 */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SENSOR_ERR_SAMPLES);
	__type(key, __u32);
	__type(value, struct err_sample);
} err_samples SEC(".maps");

/* 每 CPU 计数器。 */
struct blk_counters {
	__u64 issues;
	__u64 completes;
	__u64 completes_no_start; /* 完成时找不到 issue 快照（部分完成/分裂/伙伴丢失） */
	__u64 rq_full;            /* rq_start 满导致的配对丢失 */
	__u64 slow_emitted;
	__u64 slow_dropped;       /* 令牌桶限速丢弃的慢 IO 事件 */
	__u64 errors;             /* error != 0 的完成 */
	__u64 key_collisions;     /* 同 (dev,sector) 并发在途 issue（#46：撞键=显式降级信号） */
	__u64 err_bucket_dropped; /* err_buckets 满导致的桶计数丢失（#44） */
	/* #71 三段定位：样本数与「跳过不计」的缺失/乱序计数（绝不伪造样本）。 */
	__u64 stage_q2g;
	__u64 stage_q2d;
	__u64 stage_d2c;
	__u64 stage_q_missing;      /* 完成时缺 Q（bio_queue 未覆盖/未消费到） */
	__u64 stage_g_missing;      /* 完成时缺 G（getrq 未覆盖） */
	__u64 stage_order_bad;      /* 时间戳乱序（单调钟下不应出现，防御性计数） */
	__u64 completes_no_issue;   /* 有快照但从未下发（D 缺失）的完成 */
	__u64 size_samples;         /* 进入 IO 大小分布的样本数 */
	__u64 bioq_events;          /* block_bio_queue 触发数（覆盖率观测） */
	__u64 bioq_expired;         /* 消费时 Q 超 TTL 被拒的次数 */
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct blk_counters);
} blk_counters SEC(".maps");

/* 配置：key0 = 慢 IO 阈值（微秒），用户态加载后写入。 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} blk_config SEC(".maps");

SENSOR_DEFINE_EVENTS(events, 65536);

/* ---- 帮助 ---- */

static __always_inline struct blk_counters *counters(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&blk_counters, &key);
}

static __always_inline struct dev_agg *dev_agg_of(__u32 dev)
{
	struct dev_agg *d = bpf_map_lookup_elem(&dev_stats, &dev);
	if (!d) {
		__u32 zk = 0;
		struct dev_agg *zero = bpf_map_lookup_elem(&dev_zero, &zk);
		if (zero &&
		    bpf_map_update_elem(&dev_stats, &dev, zero, BPF_NOEXIST) == 0)
			d = bpf_map_lookup_elem(&dev_stats, &dev);
	}
	return d;
}

static __always_inline __u8 dir_of(const volatile char *rwbs)
{
	/* rwbs 首字符：W=写 D=discard（按写方向近似），其余按读方向。 */
	char c = 0;
	__builtin_memcpy(&c, (const void *)rwbs, 1);
	return (c == 'W' || c == 'D') ? 1 : 0;
}

/* consume_bio_q 取出并删除键对应的 Q 时间戳（#71）。
 * 新鲜（≤ BIO_Q_TTL）才返回；过期计 bioq_expired 并按缺失处理（返回 0），
 * 绝不把陈旧 Q 配给新请求。getrq 与 issue 两条路径共用。 */
static __always_inline __u64 consume_bio_q(struct rq_key *key, __u64 now,
					   struct blk_counters *c)
{
	struct bio_q_val *bq = bpf_map_lookup_elem(&bio_q, key);
	__u64 q = 0;

	if (!bq)
		return 0;
	if (now >= bq->ts && now - bq->ts <= BIO_Q_TTL_NS)
		q = bq->ts;
	else if (c)
		c->bioq_expired++;
	bpf_map_delete_elem(&bio_q, key);
	return q;
}

/* ---- 程序 ---- */

/* ---- #71 Q/G 时间戳采集 ---- */

SEC("tracepoint/block/block_bio_queue")
int tp_block_bio_queue(struct tp_block_bio *ctx)
{
	struct blk_counters *c = counters();
	if (c)
		c->bioq_events++;

	__u64 now = bpf_ktime_get_ns();
	struct rq_key key = {
		.dev = ctx->dev,
		.sector = ctx->sector,
	};
	/* keep-latest + 消费即删（见 bio_q map 注释）：同键复用取最新 Q，
	 * 新鲜条目直接覆盖；并发同键的先到者由 getrq 先消费。 */
	struct bio_q_val val = { .ts = now };
	if (bpf_map_update_elem(&bio_q, &key, &val, BPF_ANY) != 0 && c)
		c->rq_full++; /* LRU 满/竞态失败：Q 缺失可观测，绝不静默 */
	return 0;
}

SEC("tracepoint/block/block_getrq")
int tp_block_getrq(struct tp_block_bio *ctx)
{
	struct blk_counters *c = counters();
	__u64 now = bpf_ktime_get_ns();
	struct rq_key key = {
		.dev = ctx->dev,
		.sector = ctx->sector,
	};

	/* 消费 Q（本 bio 已获得请求，同步发生在同一次提交路径内）。 */
	__u64 q_ts = consume_bio_q(&key, now, c);

	/* #46：同 (dev,sector) 已有在途快照（并发同扇区）→ keep-earliest，
	 * 计数 + contended 标，不跨请求补时间戳。 */
	struct rq_start_val *exist = bpf_map_lookup_elem(&rq_start, &key);
	if (exist) {
		if (c)
			c->key_collisions++;
		exist->contended = 1;
		return 0;
	}

	struct rq_start_val val;
	__builtin_memset(&val, 0, sizeof(val));
	__u64 bio_bytes = (__u64)ctx->nr_sector << 9;
	val.q_ts = q_ts;
	val.g_ts = now;
	val.dev = ctx->dev;
	val.bytes = bio_bytes > 0xFFFFFFFFull ? 0xFFFFFFFFu : (__u32)bio_bytes;
	val.dir = dir_of(ctx->rwbs);
	val.tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	__builtin_memcpy(val.comm, ctx->comm, sizeof(val.comm));
	if (bpf_map_update_elem(&rq_start, &key, &val, BPF_NOEXIST) != 0) {
		/* 区分并发竞态（另一 CPU 刚写入同键）与 map 满。 */
		struct rq_start_val *again = bpf_map_lookup_elem(&rq_start, &key);
		if (again) {
			if (c)
				c->key_collisions++;
			again->contended = 1;
		} else if (c) {
			c->rq_full++;
		}
	}
	return 0;
}

SEC("tracepoint/block/block_rq_issue")
int tp_block_rq_issue(struct tp_block_rq_issue *ctx)
{
	struct blk_counters *c = counters();
	if (c)
		c->issues++;

	__u64 now = bpf_ktime_get_ns();
	struct rq_key key = {
		.dev = ctx->dev,
		.sector = ctx->sector,
	};

	struct rq_start_val *exist = bpf_map_lookup_elem(&rq_start, &key);
	if (exist) {
		if (exist->ts == 0) {
			/* 正常路径：getrq 已建条目，补 D；最终请求大小以
			 * issue 侧为准（合并/拆分后的实际下发尺寸）。 */
			exist->ts = now;
			exist->bytes = ctx->bytes;
			exist->dir = dir_of(ctx->rwbs);
			if (!exist->q_ts) {
				/* getrq 未取到 Q（如 bio_queue 挂载缺失）时
				 * 再消费一次（getrq 之后才入队的边缘路径）。 */
				__u64 q = consume_bio_q(&key, now, c);
				if (q)
					exist->q_ts = q;
			}
		} else {
			/* 重试/重排队/并发同键：keep-earliest（保留最早 D），
			 * 显式计数 key_collisions 并打 contended 标（#46）。 */
			if (c)
				c->key_collisions++;
			exist->contended = 1;
		}
	} else {
		/* getrq 未覆盖（flush 请求等无 bio 路径）：建条目，Q/G 缺失
		 * 如实为 0，完成侧计入 stage_q_missing/stage_g_missing。 */
		struct rq_start_val val;
		__builtin_memset(&val, 0, sizeof(val));
		val.q_ts = consume_bio_q(&key, now, c);
		val.ts = now;
		val.dev = ctx->dev;
		val.bytes = ctx->bytes;
		val.dir = dir_of(ctx->rwbs);
		val.tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
		__builtin_memcpy(val.comm, ctx->comm, sizeof(val.comm));
		if (bpf_map_update_elem(&rq_start, &key, &val, BPF_NOEXIST) != 0) {
			struct rq_start_val *again = bpf_map_lookup_elem(&rq_start, &key);
			if (again) {
				if (c)
					c->key_collisions++;
				again->contended = 1;
			} else if (c) {
				c->rq_full++;
			}
		}
	}

	struct dev_agg *d = dev_agg_of(ctx->dev);
	(void)d; /* issue 侧只确保条目存在；吞吐在完成侧累计 */
	return 0;
}

SEC("tracepoint/block/block_rq_complete")
int tp_block_rq_complete(struct tp_block_rq_complete *ctx)
{
	struct blk_counters *c = counters();
	if (c)
		c->completes++;

	struct rq_key key = {
		.dev = ctx->dev,
		.sector = ctx->sector,
	};
	struct rq_start_val *v = bpf_map_lookup_elem(&rq_start, &key);

	/* #44：错误完成先于配对快照处理——错误是坏盘信号，不依赖 issue
	 * 快照是否存在（部分完成/伙伴丢失的错误同样要计入）。 */
	if (ctx->error != 0) {
		if (c)
			c->errors++;
		__u8 err_dir = dir_of(ctx->rwbs);
		struct dev_agg *de = dev_agg_of(ctx->dev);
		if (de) {
			de->errors++;
			if (err_dir)
				de->wr_errs++;
			else
				de->rd_errs++;
		}
		/* 1MiB 桶聚合：同一 LBA 区间反复出错 = 盘体劣化信号。 */
		struct err_bucket_key bk = {
			.dev = ctx->dev,
			.bucket = (__u32)(ctx->sector >> 11),
		};
		__u64 *bc = bpf_map_lookup_elem(&err_buckets, &bk);
		if (bc) {
			(*bc)++;
		} else {
			__u64 one = 1;
			if (bpf_map_update_elem(&err_buckets, &bk, &one, BPF_ANY) != 0 && c)
				c->err_bucket_dropped++;
		}
		/* 有界采样明细（每 CPU 16 槽，prandom 选槽覆盖）。 */
		__u32 sslot = bpf_get_prandom_u32() & (SENSOR_ERR_SAMPLES - 1);
		struct err_sample *s = bpf_map_lookup_elem(&err_samples, &sslot);
		if (s) {
			s->ts_ns = bpf_ktime_get_ns();
			s->sector = ctx->sector;
			s->dev = ctx->dev;
			s->error = ctx->error;
			s->dir = err_dir;
			if (v)
				__builtin_memcpy(s->comm, v->comm, sizeof(s->comm));
			else
				bpf_get_current_comm(s->comm, sizeof(s->comm));
		}
	}

	if (!v) {
		/* 部分完成的后续轮 / 伙伴被先到的 complete 消费（见头注释）。 */
		if (c)
			c->completes_no_start++;
		return 0;
	}
	__u64 now = bpf_ktime_get_ns();
	__u64 q_ts = v->q_ts;
	__u64 g_ts = v->g_ts;
	__u64 d_ts = v->ts;
	__u32 bytes = v->bytes;
	__u8 dir = v->dir;
	__u8 contended = v->contended;
	__u32 tgid = v->tgid;
	char comm[16];
	__builtin_memcpy(comm, v->comm, sizeof(comm));
	bpf_map_delete_elem(&rq_start, &key);

	struct dev_agg *d = dev_agg_of(ctx->dev);

	/* #71 三段样本：时间戳齐全才计入对应段，缺失/乱序只计数——
	 * 段缺失绝不拿别的段凑数，也绝不伪造样本（用户态据此如实上报）。 */
	if (!q_ts && c)
		c->stage_q_missing++;
	if (!g_ts && c)
		c->stage_g_missing++;
	if (q_ts && g_ts) {
		if (g_ts >= q_ts && d) {
			d->q2g_slots[sensor_log2_slot((g_ts - q_ts) / 1000,
						     SENSOR_MAX_SLOTS)]++;
			if (c)
				c->stage_q2g++;
		} else if (c) {
			c->stage_order_bad++;
		}
	}
	if (q_ts && d_ts) {
		if (d_ts >= q_ts && d) {
			d->q2d_slots[sensor_log2_slot((d_ts - q_ts) / 1000,
						     SENSOR_MAX_SLOTS)]++;
			if (c)
				c->stage_q2d++;
		} else if (c) {
			c->stage_order_bad++;
		}
	}
	if (d_ts) {
		if (now >= d_ts && d) {
			d->d2c_slots[sensor_log2_slot((now - d_ts) / 1000,
						     SENSOR_MAX_SLOTS)]++;
			if (c)
				c->stage_d2c++;
		} else if (c) {
			c->stage_order_bad++;
		}
	} else if (c) {
		/* 有快照却从未下发（getrq 建条目后 issue 缺失）：总延迟
		 * 与慢 IO 无从计算，跳过不计，绝不按 0 延迟上报。 */
		c->completes_no_issue++;
	}

	/* #71 IO 大小分布：最终请求大小（issue 侧覆盖为合并后尺寸），
	 * 字节 log2 桶（与用户态 histolog 同定义，>2GiB 钳进末桶）。 */
	__u64 sz = bytes;
	if (!sz)
		sz = (__u64)ctx->nr_sector << 9;
	if (sz && d) {
		d->size_slots[sensor_log2_slot(sz, SENSOR_MAX_SLOTS)]++;
		if (c)
			c->size_samples++;
	}

	/* 吞吐聚合（按设备）：完成即计，不依赖 D。 */
	if (d) {
		if (dir) {
			d->wr_ios++;
			d->wr_bytes += bytes;
		} else {
			d->rd_ios++;
			d->rd_bytes += bytes;
		}
	}

	if (!d_ts)
		return 0;
	__u32 delta_us = (__u32)((now - d_ts) / 1000);

	/* 总延迟直方图（issue→complete 单段，#11 原语义）。 */
	if (d)
		d->slots[sensor_log2_slot(delta_us, SENSOR_MAX_SLOTS)]++;

	/* 慢 IO 事件：阈值判断 + 每设备令牌桶限速。 */
	__u32 key0 = 0;
	__u32 *threshold_us = bpf_map_lookup_elem(&blk_config, &key0);
	if (!threshold_us || delta_us < *threshold_us || bytes == 0)
		return 0;
	if (delta_us < 1000) /* 阈值下界保护：慢 IO 至少 1ms 才有意义 */
		return 0;

	/* 设备键先落到栈上局部：ctx 派生指针（ctx+8）不能直接当 helper 的
	 * key 参数——验证器拒绝 dereference of modified ctx ptr off=8。 */
	__u32 dev = ctx->dev;
	struct slow_token *t = bpf_map_lookup_elem(&slow_token, &dev);
	if (!t) {
		struct slow_token init = { .tokens = 5, .last_ns = now };
		bpf_map_update_elem(&slow_token, &dev, &init, BPF_ANY);
		t = bpf_map_lookup_elem(&slow_token, &dev);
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
			c->slow_dropped++;
		return 0;
	}
	t->tokens--;

	struct blk_slow_io_event evt = {
		.ts_ns = now,
		.dev = ctx->dev,
		.bytes = bytes,
		.delta_us = delta_us,
		.tgid = tgid,
		.dir = dir,
		.contended = contended,
	};
	__builtin_memcpy(evt.comm, comm, sizeof(evt.comm));
	if (SENSOR_EMIT_EVENT(ctx, events, &evt, sizeof(evt)) == 0) {
		if (c)
			c->slow_emitted++;
	} else if (c) {
		c->slow_dropped++;
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
