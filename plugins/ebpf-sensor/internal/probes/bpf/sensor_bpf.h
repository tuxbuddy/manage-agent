/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sensor_bpf.h — ebpf-sensor 各探针共享的 BPF C 侧基础支撑头。
 *
 * 设计目标：自包含（不依赖 vmlinux.h 与宿主内核头文件），使 BPF 目标代码
 * 可以在任何带 BPF 后端的 clang 上交叉编译（bpf2go 产物随源码入库）。
 *
 * 包含：
 *   1. 内核基本整数类型（优先 <linux/types.h>，缺失时自行定义）；
 *   2. vendored libbpf 头（bpf_helpers.h / bpf_core_read.h / bpf_endian.h，
 *      LGPL-2.1 OR BSD-2-Clause 双许可，见同目录 LICENSE.BSD-2-Clause）；
 *   3. log2 桶计算——与用户态 internal/histolog 的桶定义严格一致；
 *   4. 事件传输抽象：ringbuf 优先，-DSENSOR_USE_PERFBUF 时回退 perf_event_array。
 */
#ifndef SENSOR_BPF_H
#define SENSOR_BPF_H

#ifdef __has_include
#if __has_include(<linux/types.h>)
#include <linux/types.h>
#endif
#endif

#ifndef __u8
typedef signed char __s8;
typedef unsigned char __u8;
typedef signed short __s16;
typedef unsigned short __u16;
typedef signed int __s32;
typedef unsigned int __u32;
typedef signed long long __s64;
typedef unsigned long long __u64;
#endif

typedef __u16 __be16;
typedef __u32 __be32;
typedef __u64 __be64;
typedef __u32 __wsum;

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

#ifndef TASK_COMM_LEN
#define TASK_COMM_LEN 16
#endif

#ifndef RWBS_LEN
#define RWBS_LEN 8
#endif

/* ---- 常量：与 linux/bpf.h、net/tcp_states.h、asm-generic 等价的最小子集 ----
 * 以宏（而非 enum）定义并加 #ifndef 守卫：宿主有内核头时可直接使用其定义。 */

/* bpf_map_type */
#ifndef BPF_MAP_TYPE_HASH
#define BPF_MAP_TYPE_HASH 1
#endif
#ifndef BPF_MAP_TYPE_ARRAY
#define BPF_MAP_TYPE_ARRAY 2
#endif
#ifndef BPF_MAP_TYPE_PERF_EVENT_ARRAY
#define BPF_MAP_TYPE_PERF_EVENT_ARRAY 4
#endif
#ifndef BPF_MAP_TYPE_PERCPU_HASH
#define BPF_MAP_TYPE_PERCPU_HASH 5
#endif
#ifndef BPF_MAP_TYPE_PERCPU_ARRAY
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#endif
#ifndef BPF_MAP_TYPE_LRU_HASH
#define BPF_MAP_TYPE_LRU_HASH 9
#endif
#ifndef BPF_MAP_TYPE_PERCPU_LRU_HASH
#define BPF_MAP_TYPE_PERCPU_LRU_HASH 10
#endif
#ifndef BPF_MAP_TYPE_RINGBUF
#define BPF_MAP_TYPE_RINGBUF 27
#endif

/* bpf_map_update_elem flags */
#ifndef BPF_ANY
#define BPF_ANY 0
#endif
#ifndef BPF_NOEXIST
#define BPF_NOEXIST 1
#endif
#ifndef BPF_EXIST
#define BPF_EXIST 2
#endif

/* bpf_perf_event_output flags */
#ifndef BPF_F_INDEX_MASK
#define BPF_F_INDEX_MASK 0xffffffffULL
#endif
#ifndef BPF_F_CURRENT_CPU
#define BPF_F_CURRENT_CPU BPF_F_INDEX_MASK
#endif

/* TCP 状态（net/tcp_states.h） */
#ifndef TCP_ESTABLISHED
#define TCP_ESTABLISHED 1
#endif
#ifndef TCP_SYN_SENT
#define TCP_SYN_SENT 2
#endif
#ifndef TCP_CLOSE
#define TCP_CLOSE 7
#endif
#ifndef TCP_LISTEN
#define TCP_LISTEN 10
#endif

/* 地址族 */
#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

/* 块层操作码（enum req_op）：read=0，write=1；其余（flush/discard/…）按写方向近似。 */
#ifndef REQ_OP_READ
#define REQ_OP_READ 0
#endif
#ifndef REQ_OP_WRITE
#define REQ_OP_WRITE 1
#endif
#ifndef REQ_OP_MASK
#define REQ_OP_MASK ((1 << 3) - 1)
#endif

/* ---- log2 桶：与用户态 histolog.Log2Slot 严格一致 ---- */
/*
 * slot(v)：
 *   v == 0 → slot 0（覆盖 v ≤ 1）
 *   v > 0  → floor(log2(v)) + 1，即 slot i 覆盖 (2^(i-1), 2^i]，桶上界 le = 2^i。
 * 超过 SENSOR_MAX_SLOTS-1 的全部钳制进最后一桶。
 */
static __always_inline __u32 sensor_log2(__u32 v)
{
	__u32 r, shift;
	r = (v > 0xFFFF) << 4;
	v >>= r;
	shift = (v > 0xFF) << 3;
	v >>= shift;
	r |= shift;
	shift = (v > 0xF) << 2;
	v >>= shift;
	r |= shift;
	shift = (v > 0x3) << 1;
	v >>= shift;
	r |= shift;
	r |= (v > 1);
	return r;
}

static __always_inline __u32 sensor_log2_slot(__u64 v, __u32 max_slots)
{
	__u32 slot;
	if (v == 0)
		return 0;
	slot = sensor_log2((__u32)(v > 0xFFFFFFFFull ? 0xFFFFFFFFull : v)) + 1;
	return slot >= max_slots ? max_slots - 1 : slot;
}

/* ---- 事件传输：ringbuf 优先；SENSOR_USE_PERFBUF 回退 perf_event_array ---- */
/*
 * 用法（探针 C 文件内，符号名固定为 events_map，与 Go 加载器约定一致）：
 *   SENSOR_DEFINE_EVENTS(events, max_entries)
 *   SENSOR_EMIT_EVENT(ctx, events, &evt, sizeof(evt))
 * 返回 0 表示成功；ringbuf 满或 perfbuf 无 CPU 缓冲时返回负值（探针侧自行计数）。
 */
#ifdef SENSOR_USE_PERFBUF

#define SENSOR_EVENT_MAP_TYPE BPF_MAP_TYPE_PERF_EVENT_ARRAY

#define SENSOR_DEFINE_EVENTS(name, cap)                                        \
	struct {                                                               \
		__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);                   \
		__uint(max_entries, cap);                                      \
		__type(key, __u32);                                            \
		__type(value, __u32);                                          \
	} name##_map SEC(".maps")

#define SENSOR_EMIT_EVENT(ctx, name, data, size)                               \
	bpf_perf_event_output((ctx), &(name##_map), BPF_F_CURRENT_CPU,         \
			      (data), (size))

#else /* ringbuf（默认） */

#define SENSOR_EVENT_MAP_TYPE BPF_MAP_TYPE_RINGBUF

#define SENSOR_DEFINE_EVENTS(name, cap)                                        \
	struct {                                                               \
		__uint(type, BPF_MAP_TYPE_RINGBUF);                            \
		__uint(max_entries, cap);                                      \
	} name##_map SEC(".maps")

#define SENSOR_EMIT_EVENT(ctx, name, data, size)                               \
	({                                                                     \
		void *___p = bpf_ringbuf_reserve(&(name##_map), (size), 0);    \
		if (___p) {                                                    \
			__builtin_memcpy(___p, (data), (size));                \
			bpf_ringbuf_submit(___p, 0);                           \
		}                                                              \
		___p ? 0 : -1;                                                 \
	})

#endif /* SENSOR_USE_PERFBUF */

#endif /* SENSOR_BPF_H */
