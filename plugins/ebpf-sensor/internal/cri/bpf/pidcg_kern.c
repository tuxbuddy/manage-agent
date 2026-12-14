// SPDX-License-Identifier: GPL-2.0
/*
 * pidcg_kern.c —— 容器富化的 pid→cgroup id 记录器（manage-agent#63）。
 *
 * 背景：eBPF 事件携带的 pid 是内核初始（根）pid namespace 的编号，而
 * sensor 可能跑在私有 pid namespace 内（kind 节点容器、无 hostPID 的
 * DaemonSet）——/proc/<根pid> 在该视角下根本不存在，internal/cri 原先
 * 「读 /proc/<pid>/cgroup」的通路因此对所有事件 pid 都拿不到容器标签
 * （判据 1/2 全程 container_id 出现 0 次的根因）。
 *
 * 本程序挂在 sched:sched_switch（每次上下文切换，tracepoint 触发时
 * current = 即将切出的任务），把 (pid, tgid) → bpf_get_current_cgroup_id()
 * 记进哈希表：
 *
 *   - cgroup id 是 cgroup v2 kernfs 节点的 inode 号，与 pid namespace 无关；
 *     用户态遍历 /sys/fs/cgroup 用 stat(st_ino) 即可还原路径，随后复用
 *     既有的 ParseCgroupRef（cri-containerd-<64hex>.scope 等）拿到容器 ID；
 *   - 任何能在事件里出现的任务必然在 sensor 启动后被调度过（否则产生不了
 *     事件），且一个调度时间片内必然经历 sched_switch 切出 → 必被记录；
 *   - 键同时写入 pid 与 tgid 两个半字：迁移/唤醒事件的 pid 字段可能是线程
 *     号也可能是线程组号，无需在用户态区分 helper 的高低位语义。
 *
 * 挂载失败（内核过老 / 无权限）时调用方降级为直接读 /proc 的旧行为。
 */
#include <bpf/sensor_bpf.h>

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 131072);
	__type(key, __u32);
	__type(value, __u64);
} pidcg SEC(".maps");

SEC("tracepoint/sched/sched_switch")
int pidcg_record(void *ctx)
{
	__u64 pt = bpf_get_current_pid_tgid();
	__u64 cgid = bpf_get_current_cgroup_id();
	__u32 lo = (__u32)pt;
	__u32 hi = (__u32)(pt >> 32);

	(void)ctx;
	if (!cgid)
		return 0;
	bpf_map_update_elem(&pidcg, &lo, &cgid, BPF_ANY);
	if (hi && hi != lo)
		bpf_map_update_elem(&pidcg, &hi, &cgid, BPF_ANY);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
