// SPDX-License-Identifier: GPL-2.0
/*
 * tcp_kern.c — TCP 网络探针（manage-agent#12）的 BPF 侧实现。
 *
 * 挂载点（tp_btf，需要内核 BTF，≥5.5）：
 *   - tcp/tcp_retransmit_skb   重传计数 + 目的网段聚合 + RTT 采样
 *   - sock/inet_sock_set_state 建连延迟（SYN_SENT→ESTABLISHED）与失败计数
 *   - tcp/tcp_send_reset       本机发出 RST 计数 + 限速五元组快照
 *   - tcp/tcp_receive_reset    收到 RST 计数 + 限速五元组快照
 *
 * 聚合全部在内核侧完成（per-CPU 计数器 / LRU 前缀桶 / log2 直方图），用户态
 * 按窗口读取清零。reset 五元组快照以 BPF_NOEXIST 去重 + LRU 上限 64 做限速。
 *
 * 基数保护：
 *   - 目的网段桶为 PERCPU_LRU_HASH（v4 /24、v6 /48 前缀），上限 1024；
 *   - 建连起点按 sock 指针 LRU（8192），连接关闭即回收，LRU 兜底淘汰；
 *   - RTT 读取内核已维护的 tcp_sock.srtt_us（事件驱动采样，无逐包开销）。
 *
 * 隐私边界：只处理 TCP 状态/时延元数据与 IP/端口五元组，不读取任何报文 payload。
 *
 * CO-RE 说明：tp_btf 参数虽为可信指针，但本地声明的 struct sock 是最小结构，
 * 与内核真实布局不一致，因此所有字段一律经 BPF_CORE_READ 读取
 * （preserve_access_index 按 BTF 修正偏移）。
 */
#include <bpf/sensor_bpf.h>

#define SENSOR_MAX_SLOTS 32

/* ---- CO-RE 最小结构声明 ---- */

/* tp_btf 参数里的指针前向声明（避免每个原型各自声明局部 tag）。 */
struct sk_buff;

struct in6_addr {
	union {
		__u8 u6_addr8[16];
		__u32 u6_addr32[4];
	} in6_u;
};

struct sock_common {
	__be32 skc_daddr;
	__be32 skc_rcv_saddr;
	__be16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
};

struct sock {
	struct sock_common __sk_common;
};

/* 只用 srtt_us（4.10+ 稳定）：srtt = srtt_us >> 3 微秒。 */
struct tcp_sock {
	__u32 srtt_us;
};

/* ---- 键与事件结构 ---- */

/* 目的网段前缀键：v4 用 addr[0]（/24 掩码后），v6 用 addr[0..2]（/48）。 */
struct dest_key {
	__u8 family;
	__u32 addr[4];
};

/* RST 五元组快照键（dir：0=本机发出，1=收到）。 */
struct reset_key {
	__u8 dir;
	__u8 family;
	__u16 sport;
	__u16 dport;
	__u32 saddr[4];
	__u32 daddr[4];
};

struct tcp_counters {
	__u64 retrans;
	__u64 resets_sent;
	__u64 resets_recv;
	__u64 reset_tuple_full; /* reset 快照 LRU 满导致的丢弃 */
	__u64 connect_ok;
	__u64 connect_timeout;
	__u64 connect_fail;
	__u64 connect_no_start;
	__u64 rtt_samples;
	__u64 connect_samples;
};

struct cpu_hist {
	__u64 slots[SENSOR_MAX_SLOTS];
};

/* ---- map ---- */

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct tcp_counters);
} tcp_counters SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct dest_key);
	__type(value, __u64);
} dest_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cpu_hist);
} hist_connect SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cpu_hist);
} hist_rtt SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64); /* sock 指针 */
	__type(value, __u64);
} connect_start SEC(".maps");

/* sock → 连接发起进程 tgid（#61 容器富化的 pid 抓手）。
 * 只在**进程上下文**写入：newstate==TCP_SYN_SENT 由 connect(2) 置位，
 * 此刻 current 即发起进程；重传发生在 softirq（current 是被打断的任意
 * 任务），直接取 current 会把重传记到无关进程头上——绝不猜，故只记
 * 连接发起者，重传时反查归属。被动 accept 的服务端连接不经过 SYN_SENT，
 * 无发起者记录 → 不归属（如实计入 unattributed）。 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64); /* sock 指针 */
	__type(value, __u32); /* tgid */
} sock_owner SEC(".maps");

/* 每 tgid 的可归属重传计数（窗口读取清零；LRU 有界，淘汰只损归属精度）。 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32); /* tgid */
	__type(value, __u64); /* 重传次数 */
} retrans_by_tgid SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 64);
	__type(key, struct reset_key);
	__type(value, __u64); /* 最近记录时刻 */
} reset_tuples SEC(".maps");

/* ---- 帮助 ---- */

static __always_inline struct tcp_counters *counters(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&tcp_counters, &key);
}

static __always_inline void hist_record(void *map, __u64 val_us)
{
	__u32 key = 0;
	struct cpu_hist *h = bpf_map_lookup_elem(map, &key);
	if (h)
		h->slots[sensor_log2_slot(val_us, SENSOR_MAX_SLOTS)]++;
}

/* 读取内核维护的 srtt（事件驱动采样，无逐包重算）。 */
static __always_inline void sample_rtt(const struct sock *sk, struct tcp_counters *c)
{
	if (!sk)
		return;
	struct tcp_sock *tp = (struct tcp_sock *)sk;
	__u32 srtt3 = BPF_CORE_READ(tp, srtt_us);
	if (!srtt3)
		return;
	hist_record(&hist_rtt, (__u64)(srtt3 >> 3));
	if (c)
		c->rtt_samples++;
}

/* 目的网段前缀（v4 /24、v6 /48）聚合桶 +1。位运算直接作用于地址值的比特形态，
 * 与字节序无关：v4 清低 8 位 = 保留前三个八位组。 */
static __always_inline void bump_dest(const struct sock *sk)
{
	if (!sk)
		return;
	struct dest_key k;
	__builtin_memset(&k, 0, sizeof(k));
	k.family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (k.family == AF_INET) {
		k.addr[0] = BPF_CORE_READ(sk, __sk_common.skc_daddr) & 0xFFFFFF00u;
	} else if (k.family == AF_INET6) {
		struct in6_addr d6 = BPF_CORE_READ(sk, __sk_common.skc_v6_daddr);
		__builtin_memcpy(k.addr, d6.in6_u.u6_addr8, 16);
		k.addr[2] &= 0xFFFF0000u; /* /48 */
		k.addr[3] = 0;
	} else {
		return;
	}
	__u64 *v = bpf_map_lookup_elem(&dest_stats, &k);
	if (!v) {
		__u64 zero = 0;
		bpf_map_update_elem(&dest_stats, &k, &zero, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&dest_stats, &k);
	}
	if (v)
		(*v)++;
}

/* RST 五元组快照：BPF_NOEXIST 去重 + LRU 64 限速；重复 RST 每窗口只记一次。 */
static __always_inline void record_reset(const struct sock *sk, __u8 dir, struct tcp_counters *c)
{
	if (!sk)
		return;
	if (dir)
		c->resets_recv++;
	else
		c->resets_sent++;

	struct reset_key k;
	__builtin_memset(&k, 0, sizeof(k));
	k.dir = dir;
	k.family = BPF_CORE_READ(sk, __sk_common.skc_family);
	k.sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	k.dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (k.family == AF_INET) {
		k.saddr[0] = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		k.daddr[0] = BPF_CORE_READ(sk, __sk_common.skc_daddr);
	} else if (k.family == AF_INET6) {
		struct in6_addr s6 = BPF_CORE_READ(sk, __sk_common.skc_v6_rcv_saddr);
		__builtin_memcpy(k.saddr, s6.in6_u.u6_addr8, 16);
		struct in6_addr d6 = BPF_CORE_READ(sk, __sk_common.skc_v6_daddr);
		__builtin_memcpy(k.daddr, d6.in6_u.u6_addr8, 16);
	} else {
		return;
	}
	__u64 now = bpf_ktime_get_ns();
	__u64 zero = 0;
	if (bpf_map_update_elem(&reset_tuples, &k, &zero, BPF_NOEXIST) != 0) {
		/* 已存在（同五元组本窗口已记录）或 LRU 满：直接丢弃，限速优先。 */
		if (!bpf_map_lookup_elem(&reset_tuples, &k))
			c->reset_tuple_full++;
		return;
	}
	(void)now;
}

/* ---- 程序 ---- */

SEC("tp_btf/tcp_retransmit_skb")
int BPF_PROG(tp_retrans, const struct sock *sk, const struct sk_buff *skb)
{
	struct tcp_counters *c = counters();
	if (c)
		c->retrans++;
	/* 归属计数（#61）：重传发生在 softirq，current 是被打断的任意任务，
	 * 不可直接采信——反查连接发起者（进程上下文记录，见 sock_owner）。 */
	__u64 skid = (__u64)sk;
	__u32 *owner = bpf_map_lookup_elem(&sock_owner, &skid);
	if (owner) {
		__u32 tgid = *owner;
		__u64 *n = bpf_map_lookup_elem(&retrans_by_tgid, &tgid);
		if (n)
			(*n)++;
		else {
			__u64 one = 1;
			bpf_map_update_elem(&retrans_by_tgid, &tgid, &one, BPF_ANY);
		}
	}
	bump_dest(sk);
	sample_rtt(sk, c);
	return 0;
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(tp_state, const struct sock *sk, int oldstate, int newstate)
{
	struct tcp_counters *c = counters();
	__u64 skid = (__u64)sk;

	if (newstate == TCP_SYN_SENT) {
		__u64 now = bpf_ktime_get_ns();
		bpf_map_update_elem(&connect_start, &skid, &now, BPF_ANY);
		/* connect(2) 进程上下文：此刻 current 即连接发起进程（#61）。 */
		__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
		bpf_map_update_elem(&sock_owner, &skid, &tgid, BPF_ANY);
		return 0;
	}
	if (oldstate == TCP_SYN_SENT) {
		if (newstate == TCP_ESTABLISHED) {
			__u64 *t = bpf_map_lookup_elem(&connect_start, &skid);
			if (t) {
				__u64 now = bpf_ktime_get_ns();
				hist_record(&hist_connect, (now - *t) / 1000);
				bpf_map_delete_elem(&connect_start, &skid);
				if (c) {
					c->connect_ok++;
					c->connect_samples++;
				}
			} else if (c) {
				c->connect_no_start++;
			}
		} else if (newstate == TCP_CLOSE) {
			bpf_map_delete_elem(&connect_start, &skid);
			bpf_map_delete_elem(&sock_owner, &skid);
			if (c)
				c->connect_timeout++;
		} else if (c) {
			c->connect_fail++;
		}
		return 0;
	}
	if (oldstate == TCP_ESTABLISHED && newstate == TCP_CLOSE) {
		/* 连接关闭时采样整条连接最新 srtt。 */
		sample_rtt(sk, c);
	}
	if (newstate == TCP_CLOSE) {
		bpf_map_delete_elem(&connect_start, &skid);
		bpf_map_delete_elem(&sock_owner, &skid);
	}
	return 0;
}

SEC("tp_btf/tcp_send_reset")
int BPF_PROG(tp_send_reset, const struct sock *sk, const struct sk_buff *skb)
{
	struct tcp_counters *c = counters();
	if (!c)
		return 0;
	record_reset(sk, 0, c);
	return 0;
}

SEC("tp_btf/tcp_receive_reset")
int BPF_PROG(tp_receive_reset, struct sock *sk)
{
	struct tcp_counters *c = counters();
	if (!c)
		return 0;
	record_reset(sk, 1, c);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
