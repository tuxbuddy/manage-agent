#!/usr/bin/env bash
# correctness-scenarios.sh — 真实内核正确性场景对账（manage-agent #46/#47/#48；
# 场景扩面 offcpu/tcp/reclaim/profile/oom：tuxbuddy/manage#17）
#
# 在「已构建传感器的 Linux 主机/容器（root）」上逐场景：
#   1) 快照 /proc（或 cgroup/nstat）对账基线 V0；
#   2) 启动 ebpf_sensor 单探针，等 started 事件；
#   3) 跑负载 DURATION 秒；
#   4) 等 2×INTERVAL 让尾部窗口落盘 → 停探针 → 快照 V1（探针窗口 ⊆ [V0,V1]，
#      因此「发射计数 ≤ 系统侧增量」是硬不变量，差值=探针窗口外事件+覆盖外
#      事件，逐项解释）；
#   5) 解析传感器 JSON Lines 输出对账，逐场景 PASS/FAIL。
#
# 接口（环境变量）：
#   SENSOR_BIN  ebpf_sensor 二进制路径（缺省：PATH 中 ebpf_sensor，其次
#               仓库相对路径 ../../bin/plugins/ebpf_sensor/ebpf_sensor）
#   PROBE       blockio | vfs | irq | offcpu | tcp | reclaim | profile | oom | all
#               （默认 all）
#   DURATION    每场景负载秒数（默认 15）
#   INTERVAL    探针聚合窗口秒（默认 5，透传 ebpf_sensor -interval）
#   OUT_DIR     证据/输出目录（默认 ./correctness-scenarios-out）
#
# 退出码：0 = 全部 PASS（SKIP 不计失败）；1 = 至少一个 FAIL；
#         2 = 环境/用法错误（非 root、缺 python3、缺传感器二进制、PROBE 名非法等）。
#
# 场景与判定：
#   blockio（#46）：loop 设备上 4 路并发同扇区直写（fio 优先、dd 回退）——
#       completes>0；completes 与 /proc/diskstats 读写完成增量同量级
#       （[0.3×, 3×]+容差，吸收 request/bio 粒度差）；issues/completes/
#       completes_no_start/key_collisions 逐窗口汇总打印（撞键数为信息项：
#       并发同扇区是否实际重叠取决于时序，确定性覆盖由单测 pairSim 承担）。
#   vfs（#47）：drop_caches 后 mmap 触页制造 major fault——
#       分母对齐探针存活期：delta = V1 − vfs.stats.vmstat_base（探针 Start 时
#       的 pgmajfault 基线；缺省回退 V0）。V0→基线 段是传感器自身冷启动 major
#       （drop_caches 后 15MB 二进制冷读盘，QEMU 实测占 V0→V1 增量的六至八成），
#       探针尚不存在、窗口结构上不可能覆盖——必须从分母剔除，这是对齐不是放宽；
#       发射累计 ≤ delta（硬）；delta>0 时 发射 ≥ 0.5×delta（覆盖度：分母只剩
#       探针存活期负载 + 停探针后的空闲尾段）；发射累计 == Σ vfs.stats.major_faults
#       （内部一致）；事件 labels 必须 source=proc-vmstat + degraded=true
#       （语义护栏）；drop_caches 不可用时按 delta=0 一致性判定。
#   irq（#48）：loopback ping 洪泛 + 磁盘 IO——
#       每个发射 vec：E ≤ /proc/softirqs 该 vec 增量（硬）；
#       每个发射 IRQ（能在 /proc/interrupts 数字行匹配者）：E ≤ 增量为 PASS，
#       增量 < E ≤ 2×增量+8 记 WARN（共享中断线 trace 按 action 计、/proc 按
#       中断计的粒度差，QEMU 单 action 设备不应触发），> 2×+8 判 FAIL（重复计数）；
#       IPI/LOC 等非数字行匹配不到的发射项仅记信息；总发射 >0。
#   offcpu（manage#17）：python 0.2s sleep 循环制造可控阻塞——
#       offcpu.stats 窗口>0 且 counted>0；wait_count[interruptible]>0（sleep =
#       可中断等待类，wait_class 覆盖预期）；counted ≤ /proc/stat ctxt 全局
#       上下文切换增量（每个计入样本恰对应一次切出，硬）；per-pid 旁证在负载
#       pid 进 offcpu.top 时启用：pid 发射计数 ≤ /proc/<pid>/status 上下文
#       切换增量（进程出生即基线，硬）；/proc/<pid>/schedstat run_delay 只作
#       观测面——run_delay 是「可运行但未上 CPU」的排队时长，自愿睡眠不计入，
#       对 sleep 负载与 offcpu wait_ns 不构成对账界（x86 矩阵 49646703882
#       实证曾因误判方向两档 FAIL；schedstats 关闭的内核降级为信息）；pid 未
#       进 top-K（长睡守护进程按累计时长占满 top-10）时
#       per-pid 对账降级为 WARN，全局判据仍生效。
#   tcp（manage#17）：容器内回环自建 TCP 收发制造重传（netem loss 首选；
#       tc/sch_netem 不可用回退 listen backlog 溢出 → 客户端 SYN 重传）——
#       Σ net.tcp_retrans 事件 value>0 且 TcpRetransSegs 增量>0（旁证硬）；
#       发射 ≤ 增量×1.5+128（tracepoint 还覆盖 SYN-ACK 重传等不计入 SNMP 的
#       路径、且是全机口径 vs SNMP 的 netns 口径——容差吸收路径差/跨 netns
#       噪声，实测锚定 linuxkit 7.0.14 netem loss=20%：发射 392/增量 329；
#       逐事件重复计数 ≈2× 必红）；发射 ≥ 0.1×增量（回环负载应主导增量）；
#       对账源 nstat -az TcpRetransSegs 优先、/proc/net/snmp 兜底（同一 SNMP
#       计数器）。netns 对齐：矩阵 VM 单 netns 天然成立；共享宿主多 netns
#       下跨 netns 重传只进发射不进分母（上界容差吸收），本地容器验证建议
#       --network host。
#   reclaim（manage#17）：cgroup memory.max=40MiB + victim 自迁移进测试
#       cgroup 写 64MiB 页缓存再循环重读（页缓存记账归属正确）制造 memcg
#       直接回收——
#       reclaim.stats ends>0（硬）；memory.direct_reclaim 直方图样本>0（硬）；
#       cgroup memory.stat pgscan 增量>0（旁证系统侧确有回收扫描）且样本
#       ≤ pgscan×2+256（样本=回收完成尝试、pgscan=页扫描数，粒度差与跨
#       cgroup 回收噪声用容差吸收）；v2 memory.events max 增量记信息。
#       cgroup memory 控制器不可用（v2 未委托 memory 且无 v1 memory 挂载）
#       → SKIP 不败档。
#   profile（manage#17）：python/bash 用户态忙循环 + dd 内核态循环，freq 99
#       采样 -profile-duration=DURATION——
#       profile.oncpu 事件 value>0 且 == profile.artifact samples（内部一致，
#       硬）；samples>0、folded_lines>0（采样到样本层，硬）；kallsyms 可用
#       （root 可读到非 0 地址符号）时符号化帧数>0（内核 kallsyms 符号层，
#       硬）；kallsyms 受限（kptr_restrict）时符号化层降级为信息并记 WARN，
#       标注待真实内核档验证；用户态符号化（ELF/debuginfo，无 debuginfod
#       不外呼）按 artifact 字段如实记信息。
#   oom（manage#17）：cgroup memory.max=32MiB + swap 压 0 + anon 吃光
#       （PR_SET_NAME 标志 comm=oom-eater）触发 memcg OOM kill——
#       memory.oom 事件匹配 victim（comm=oom-eater 或 pid/tgid 匹配）≥1（硬）；
#       事件 cgroup_id == 测试 cgroup inode（bpf_get_current_cgroup_id 的
#       kernfs id 与 stat %i 同源；victim 自触发 → current=victim，归属可硬
#       判；stat 不可取时降级 WARN）；memory.events oom_kill（老内核按 oom、
#       v1 按 failcnt 逐级回退）增量>0（旁证硬）且 matched ≤ 增量+2（重复
#       计数护栏）。cgroup 不可用 → SKIP 不败档。
#
# 报告：跑完在 OUT_DIR/report.sha256 写全部证据文件的 sha256 清单（判据红绿
#       可判 + 报告可对账；清单自身哈希打在 stdout 供 CI 日志比对）。
#
# 前置：root（BPF/tracefs/drop_caches/cgroup）、python3、可写 OUT_DIR。
# 由 manage 仓 QEMU 内核矩阵（scripts/ci/ebpf-kernel-matrix.sh；yaml tiers
# scenarios 列表随 manage#17 扩面）在 VM 内以 PROBE=<场景名> 逐场景调用；
# 也可手工运行。
set -uo pipefail

PROBE="${PROBE:-all}"
DURATION="${DURATION:-15}"
INTERVAL="${INTERVAL:-5}"
OUT_DIR="${OUT_DIR:-$PWD/correctness-scenarios-out}"
SENSOR_BIN="${SENSOR_BIN:-}"

# 探针窗口直接透传 -interval（>0 即生效，无下限钳制）；对账按生效值等待。
INTERVAL_EFFECTIVE="$INTERVAL"

PASS_N=0; FAIL_N=0; SKIP_N=0; WARN_N=0
ASSERT="$OUT_DIR/assertions.txt"

say()  { printf '%s\n' "$*"; }
note() { printf '%s\n' "$*" >> "$ASSERT"; say "  $*"; }
ok()   { note "PASS $*"; PASS_N=$((PASS_N+1)); }
bad()  { note "FAIL $*"; FAIL_N=$((FAIL_N+1)); }
# 对账 python 内的 WARN 行由 irq 场景按行计数折算（不经本函数），保留备用
# shellcheck disable=SC2329
warn() { note "WARN $*"; WARN_N=$((WARN_N+1)); }
skipped() { note "SKIP $*"; SKIP_N=$((SKIP_N+1)); }
die()  { say "ERROR: $*" >&2; exit 2; }

# ---- 前置检查（用法校验在前：无 root 也能验参数面；环境校验随后） ----
case "$PROBE" in
	blockio|vfs|irq|offcpu|tcp|reclaim|profile|oom|all) ;;
	*) die "PROBE 取值 blockio|vfs|irq|offcpu|tcp|reclaim|profile|oom|all，got: $PROBE" ;;
esac
case "$DURATION" in ''|*[!0-9]*) die "DURATION 需正整数秒" ;; esac
case "$INTERVAL" in ''|*[!0-9]*) die "INTERVAL 需正整数秒" ;; esac
[ "$(id -u)" -eq 0 ] || die "需要 root（BPF/tracefs/drop_caches/cgroup）"
command -v python3 >/dev/null 2>&1 || die "需要 python3 做数值对账"

if [ -z "$SENSOR_BIN" ]; then
	if command -v ebpf_sensor >/dev/null 2>&1; then
		SENSOR_BIN="$(command -v ebpf_sensor)"
	elif [ -x "$(dirname "$0")/../../../bin/plugins/ebpf_sensor/ebpf_sensor" ]; then
		SENSOR_BIN="$(cd "$(dirname "$0")/../../.." && pwd)/bin/plugins/ebpf_sensor/ebpf_sensor"
	fi
fi
[ -n "$SENSOR_BIN" ] && [ -x "$SENSOR_BIN" ] || die "找不到 ebpf_sensor（设 SENSOR_BIN=路径）"

mkdir -p "$OUT_DIR" || die "无法创建 OUT_DIR=$OUT_DIR"
: > "$ASSERT"
say "== correctness-scenarios: probe=$PROBE duration=${DURATION}s interval=${INTERVAL_EFFECTIVE}s"
say "== sensor=$SENSOR_BIN out=$OUT_DIR"
uname -r > "$OUT_DIR/kernel.txt"; uname -m >> "$OUT_DIR/kernel.txt"

# ---- 探针启停 ----
SENSOR_PID=""
LOAD_PIDS=""        # 负载进程 pid 集合（trap 兜底清理）
NETEM_APPLIED=0     # tcp 场景给 lo 挂的 netem qdisc（trap 兜底卸载）
CG_CLEANUP=""       # 待清理 cgroup 列表（"v2:/sys/fs/cgroup/x" 形态；trap 兜底）
# kernel_unsupported_reason：探针启动失败 reason 是否属「内核结构性不支持」
# （版本能力缺口，非缺陷）：4.19 无 BTF（BTF 自 5.2 起）、无 ringbuf（自 5.8
# 起）、旧 verifier 拒载新形态程序。old419 档（manage#17）按 degrade 语义
# 这类失败转 SKIP 留证据不判红——档位核心价值是「降级可见」而非「全场景
# 必过」；带宽裕度：运行时能力缺失类 unsupported 同样按事实跳过（矩阵各档
# min_attached/基线探针硬判兜底防大面积误 SKIP）。
kernel_unsupported_reason() { # $1 = reason 原文
	case "$1" in
		*"unsupported by this kernel"*|*"no BTF"*|*"/sys/kernel/btf/vmlinux not found"*|*"CO-RE relocation"*|*"variable stack access"*|*"not supported"*)
			return 0
			;;
		*) return 1 ;;
	esac
}

start_sensor() { # $1 = -probe 短名；$2 = started 事件用的全名；$3... = 可选附加参数（如 profile 的 -profile-duration 10s）
	local full="$2"
	local extra_args="${*:3}"
	: > "$OUT_DIR/sensor-$1.jsonl"
	# extra_args 由本脚本自拼装（-flag value 形态，无空格分词风险）
	# shellcheck disable=SC2086
	"$SENSOR_BIN" -probe "$1" -interval "${INTERVAL_EFFECTIVE}s" \
		-ttl "$((DURATION + 10*INTERVAL_EFFECTIVE + 60))s" \
		$extra_args \
		> "$OUT_DIR/sensor-$1.jsonl" 2> "$OUT_DIR/sensor-$1.err" &
	SENSOR_PID=$!
	local deadline=$(( $(date +%s) + 90 ))
	while [ "$(date +%s)" -lt "$deadline" ]; do
		# 单行同时匹配 phase/probe（键按字典序 phase 在前；两种顺序都容）。
		if grep -qE "\"phase\":\"started\",\"probe\":\"$full\"|\"probe\":\"$full\",\"phase\":\"started\"" \
			"$OUT_DIR/sensor-$1.jsonl" 2>/dev/null; then
			return 0
		fi
		# 单探针运行：任何 failed/skipped 都属于本探针（能力缺失/租约冲突等）。
		if grep -qE "\"phase\":\"(failed|skipped)\"" "$OUT_DIR/sensor-$1.jsonl" 2>/dev/null; then
			# reason 从 failed/skipped 行提取（避免误取 cri.status 等相邻记录的 reason）
			local _reason
			_reason="$(grep -E '"phase":"(failed|skipped)"' "$OUT_DIR/sensor-$1.jsonl" 2>/dev/null | grep -o '"reason":"[^"]*"' | head -1)"
			if kernel_unsupported_reason "$_reason"; then
				# 内核结构性不支持（4.19：无 BTF<5.2 / 无 ringbuf<5.8 / 旧 verifier
				# 拒载）——old419 degrade 语义：转 SKIP 留证据不判红（old419 实测
				# attach=2/degraded=6，5 个场景探针全部此类原因；与 fio 缺失降级同构）。
				skipped "探针 $full 内核结构性不支持（$_reason）——本档 degrade：SKIP 留证不判红"
				stop_sensor
				return 1
			fi
			bad "探针 $full 启动失败/跳过：$_reason"
			stop_sensor
			return 1
		fi
		if ! kill -0 "$SENSOR_PID" 2>/dev/null; then
			bad "传感器进程提前退出（stderr: $(head -c 300 "$OUT_DIR/sensor-$1.err" 2>/dev/null | tr '\n' ' ')）"
			SENSOR_PID=""
			return 1
		fi
		sleep 1
	done
	bad "90s 内未见 $full started 事件"
	stop_sensor
	return 1
}

stop_sensor() {
	[ -n "$SENSOR_PID" ] || return 0
	kill -TERM "$SENSOR_PID" 2>/dev/null || true
	local deadline=$(( $(date +%s) + 10 ))
	while kill -0 "$SENSOR_PID" 2>/dev/null && [ "$(date +%s)" -lt "$deadline" ]; do sleep 1; done
	kill -KILL "$SENSOR_PID" 2>/dev/null || true
	wait "$SENSOR_PID" 2>/dev/null || true
	SENSOR_PID=""
}

# cleanup 经 trap 在退出时调用（shellcheck 不识别 trap 注册，SC2329）
# shellcheck disable=SC2329
cleanup() {
	stop_sensor
	local p
	for p in ${LOAD_PIDS:-}; do kill -9 "$p" 2>/dev/null || true; done
	if [ "${NETEM_APPLIED:-0}" = "1" ]; then
		tc qdisc del dev lo root 2>/dev/null || true
		NETEM_APPLIED=0
	fi
	local cg
	for cg in ${CG_CLEANUP:-}; do cg_teardown "$cg"; done
	if [ -n "${LOOP_DEV:-}" ] && [ -b "${LOOP_DEV:-}" ]; then
		losetup -d "$LOOP_DEV" 2>/dev/null || true
	fi
}
trap cleanup EXIT

flush_windows() { sleep $(( 2 * INTERVAL_EFFECTIVE + 2 )); }

# ---- /proc 与 cgroup 对账辅助 ----
ctxt_sw() { # $1 = pid → voluntary+nonvoluntary 上下文切换合计（进程须存活）
	awk '/^voluntary_ctxt_switches/{v=$2} /^nonvoluntary_ctxt_switches/{n=$2} END{if(v!=""&&n!="")print v+n}' "/proc/$1/status" 2>/dev/null
}

schedstat_delay() { # $1 = pid → /proc/<pid>/schedstat 的 run_delay（ns，字段 2）
	awk '{print $2}' "/proc/$1/schedstat" 2>/dev/null
}

# ---- cgroup 辅助（reclaim/oom 共用；v2 优先、v1 回退） ----
cg_setup() { # $1=名称后缀 $2=memory.max 字节 $3=可选 noswap（同时压 swap 限额 0）
	# 返回 "v2:<dir>" / "v1:<dir>" / ""（不可用）
	local dir=""
	if [ -f /sys/fs/cgroup/cgroup.controllers ] &&
	   grep -qw memory /sys/fs/cgroup/cgroup.controllers 2>/dev/null; then
		# 委托 memory 给子 cgroup（容器 namespace 根通常已开启；缺则尝试开启）
		if ! grep -qw memory /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null; then
			echo +memory > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
		fi
		if grep -qw memory /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null; then
			dir="/sys/fs/cgroup/correctness-$1"
			mkdir -p "$dir" 2>/dev/null || dir=""
			if [ -n "$dir" ] && echo "$2" > "$dir/memory.max" 2>/dev/null; then
				if [ "${3:-}" = "noswap" ] && [ -f "$dir/memory.swap.max" ]; then
					echo 0 > "$dir/memory.swap.max" 2>/dev/null || true
				fi
				echo "v2:$dir"
				return 0
			fi
		fi
	fi
	if [ -d /sys/fs/cgroup/memory ] && [ -w /sys/fs/cgroup/memory ]; then
		dir="/sys/fs/cgroup/memory/correctness-$1"
		mkdir -p "$dir" 2>/dev/null || dir=""
		if [ -n "$dir" ] && echo "$2" > "$dir/memory.limit_in_bytes" 2>/dev/null; then
			if [ "${3:-}" = "noswap" ] && [ -w "$dir/memory.memsw.limit_in_bytes" ]; then
				echo "$2" > "$dir/memory.memsw.limit_in_bytes" 2>/dev/null || true
			fi
			echo "v1:$dir"
			return 0
		fi
	fi
	echo ""
	return 1
}

cg_teardown() { # $1 = cg_setup 的返回（"v2:dir"/"v1:dir"）；幂等
	[ -n "$1" ] || return 0
	local ver="${1%%:*}" dir="${1#*:}" procs p
	[ -d "$dir" ] || return 0
	# cgroup.kill（≥5.14）一键杀；否则读 procs/tasks 逐个 SIGKILL
	if [ "$ver" = "v2" ] && [ -f "$dir/cgroup.kill" ]; then
		echo 1 > "$dir/cgroup.kill" 2>/dev/null || true
	fi
	procs="$(cat "$dir/cgroup.procs" 2>/dev/null || cat "$dir/tasks" 2>/dev/null || true)"
	# procs 是 pid 列表，按词展开逐个杀
	# shellcheck disable=SC2086
	for p in $procs; do kill -9 "$p" 2>/dev/null || true; done
	sleep 1
	procs="$(cat "$dir/cgroup.procs" 2>/dev/null || cat "$dir/tasks" 2>/dev/null || true)"
	# shellcheck disable=SC2086
	for p in $procs; do kill -9 "$p" 2>/dev/null || true; done
	rmdir "$dir" 2>/dev/null || true
}

# ---- /proc 快照辅助 ----
diskstats_ios() { # $1 = maj:min → 读+写完成数合计
	local maj="${1%%:*}" min="${1##*:}" line
	line="$(awk -v m="$maj" -v n="$min" '$1==m && $2==n {print; exit}' /proc/diskstats 2>/dev/null)"
	[ -n "$line" ] || { echo ""; return 1; }
	echo "$line" | awk '{print $4 + $8}'
}

vmstat_pgmaj() {
	awk '$1=="pgmajfault" {print $2; exit}' /proc/vmstat
}

# ================= 场景 blockio（#46） =================
scenario_blockio() {
	say "-- scenario blockio（并发同扇区配对 + diskstats 对账）"
	local img="$OUT_DIR/loop-backing.img"
	LOOP_DEV=""
	if ! command -v losetup >/dev/null 2>&1; then
		skipped "blockio：无 losetup（loop 设备不可用）"; return
	fi
	dd if=/dev/zero of="$img" bs=1M count=64 status=none 2>/dev/null || { skipped "blockio：无法建 backing 文件"; return; }
	LOOP_DEV="$(losetup -f --show "$img" 2>/dev/null || true)"
	[ -n "$LOOP_DEV" ] || { skipped "blockio：losetup 失败（无 loop 模块/权限）"; return; }
	local majmin
	majmin="$(stat -c '%t:%T' "$LOOP_DEV" 2>/dev/null || echo "")"
	if [ -z "$majmin" ]; then skipped "blockio：无法取 loop 设备号"; return; fi
	# stat %t:%T 是十六进制；diskstats 用十进制
	local maj min
	maj=$((16#${majmin%%:*})); min=$((16#${majmin##*:}))
	local DEV_DEC="$maj:$min"
	say "  loop=$LOOP_DEV (dev=$DEV_DEC)"

	local v0
	v0="$(diskstats_ios "$DEV_DEC")" || { skipped "blockio：/proc/diskstats 无该设备"; return; }

	start_sensor blockio blockio_latency || return
	# 负载：4 路并发同扇区写（fio 优先；失败回退 dd 直写，直写失败再回退缓冲）
	local mode=""
	if command -v fio >/dev/null 2>&1 &&
	   fio --name=shared --filename="$LOOP_DEV" --rw=randwrite --bs=4k --size=32m \
	       --iodepth=8 --numjobs=4 --direct=1 --time_based --runtime="$DURATION" \
	       --group_reporting --output="$OUT_DIR/fio.log" 2>/dev/null; then
		mode="fio-direct"
	else
		mode="dd"
		local end=$((SECONDS + DURATION)) pids=""
		for _ in 1 2 3 4; do
			(
				while [ $SECONDS -lt $end ]; do
					dd if=/dev/zero of="$LOOP_DEV" bs=4096 count=512 conv=notrunc oflag=direct status=none 2>/dev/null ||
					dd if=/dev/zero of="$LOOP_DEV" bs=4096 count=512 conv=notrunc status=none 2>/dev/null
				done
			) &
			pids="$pids $!"
		done
		# pids 是后台负载 pid 列表，按词展开
		# shellcheck disable=SC2086
		wait $pids 2>/dev/null
	fi
	say "  workload=$mode"
	flush_windows
	stop_sensor
	local v1
	v1="$(diskstats_ios "$DEV_DEC")" || { bad "blockio：V1 diskstats 读取失败"; return; }
	[ -n "$v0" ] && [ -n "$v1" ] || { bad "blockio：diskstats 快照缺失"; return; }

	python3 - "$OUT_DIR/sensor-blockio.jsonl" "$v0" "$v1" "$mode" >> "$OUT_DIR/blockio-reconcile.txt" 2>&1 <<'PY'
import json, sys
path, v0, v1, mode = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
s = dict(completes=0, issues=0, no_start=0, collisions=0, rq_full=0, windows=0)
for line in open(path, errors="replace"):
    try:
        o = json.loads(line)
    except Exception:
        continue
    if o.get("record") == "blockio.stats":
        s["windows"] += 1
        s["completes"] += int(o.get("completes", 0))
        s["issues"]    += int(o.get("issues", 0))
        s["no_start"]  += int(o.get("completes_no_start", 0))
        s["collisions"]+= int(o.get("key_collisions", 0))
        s["rq_full"]   += int(o.get("rq_full", 0))
delta = v1 - v0
print(f"mode={mode} windows={s['windows']} completes={s['completes']} issues={s['issues']} "
      f"no_start={s['no_start']} key_collisions={s['collisions']} rq_full={s['rq_full']} "
      f"diskstats_delta_ios={delta} [{v0}->{v1}]")
# 判定：探针窗口 ⊆ 快照期 → completes ≤ delta（粒度差放宽到 3×+16）；
# 下界 0.3×-16 捕获系统性漏计（如撞键覆盖丢失配对）。
ok = (s["windows"] > 0 and s["completes"] > 0
      and s["completes"] <= delta * 3 + 16
      and s["completes"] >= delta * 0.3 - 16)
print("RESULT=" + ("PASS" if ok else "FAIL"))
PY
	local rc=$?
	if [ $rc -ne 0 ]; then
		bad "blockio：对账解析错误（rc=$rc），见 $OUT_DIR/blockio-reconcile.txt"
		return
	fi
	if grep -q '^RESULT=PASS$' "$OUT_DIR/blockio-reconcile.txt"; then
		ok "blockio 对账通过（$(grep '^mode=' "$OUT_DIR/blockio-reconcile.txt" | tail -1)）"
	else
		bad "blockio 对账失败（详见 $OUT_DIR/blockio-reconcile.txt）：$(grep -E '^(mode=|RESULT)' "$OUT_DIR/blockio-reconcile.txt" | tr '\n' ' ')"
	fi
}

# ================= 场景 vfs（#47） =================
scenario_vfs() {
	say "-- scenario vfs（major fault：pgmajfault 差值对账）"
	local f="$OUT_DIR/major-fault.bin"
	dd if=/dev/zero of="$f" bs=1M count=64 status=none 2>/dev/null || { skipped "vfs：无法建 64M 测试文件"; return; }
	sync
	local drop_ok=1
	{ echo 3 > /proc/sys/vm/drop_caches; } 2>/dev/null || drop_ok=0
	[ "$drop_ok" -eq 1 ] || say "  WARN: drop_caches 不可用（容器？）——major 可能为 0，按一致性判定"

	local v0
	v0="$(vmstat_pgmaj)" || { skipped "vfs：/proc/vmstat 无 pgmajfault"; return; }

	start_sensor vfs vfs_pagefault || return
	# 负载：清页缓存后 mmap 触页（真 major fault 路径：handle_mm_fault→filemap_fault）
	for _ in 1 2; do
		[ "$drop_ok" -eq 1 ] && { echo 3 > /proc/sys/vm/drop_caches; } 2>/dev/null
		python3 - "$f" <<'PY'
import mmap, os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    with mmap.mmap(fd, 0, access=mmap.ACCESS_READ) as m:
        for off in range(0, len(m), 4096):
            m[off]
finally:
    os.close(fd)
PY
	done
	flush_windows
	stop_sensor
	local v1
	v1="$(vmstat_pgmaj)" || { bad "vfs：V1 pgmajfault 读取失败"; return; }

	python3 - "$OUT_DIR/sensor-vfs.jsonl" "$v0" "$v1" "$drop_ok" >> "$OUT_DIR/vfs-reconcile.txt" 2>&1 <<'PY'
import json, sys
path, v0, v1, drop_ok = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
emitted = 0; n_ev = 0; stats_mf = 0; user_faults = 0; pfrec = 0
mode = None; vmstat_ok = None; bad_labels = 0; probe_base = None
for line in open(path, errors="replace"):
    try:
        o = json.loads(line)
    except Exception:
        continue
    if o.get("kind") == "memory.major_fault":
        emitted += int(o["value"]); n_ev += 1
        lab = o.get("labels") or {}
        if lab.get("source") != "proc-vmstat" or lab.get("degraded") is not True:
            bad_labels += 1
    elif o.get("record") == "vfs.stats":
        stats_mf += int(o.get("major_faults", 0))
        user_faults += int(o.get("user_faults", 0))
        mode = o.get("pf_mode"); vmstat_ok = o.get("vmstat_ok")
        if probe_base is None and o.get("vmstat_base") is not None:
            probe_base = int(o["vmstat_base"])
    elif o.get("record") == "page_faults":
        pfrec += 1
# 分母对齐探针存活期：delta = V1 − 探针 Start 基线（vfs.stats.vmstat_base）。
# V0→基线 段是传感器自身冷启动 major（drop_caches 后二进制冷读盘），探针尚
# 不存在、窗口结构上不可能覆盖——从分母剔除是对齐不是放宽：发射窗口 ⊆
# [基线, 末读] ⊆ [基线, V1]，硬不变量 发射 ≤ delta 仍然严格成立。
base_src = "probe"
if probe_base is None or probe_base > v1:
    probe_base = v0          # 基线缺失（Start 读取失败且未恢复）→ 回退旧口径
    base_src = "v0-fallback"
delta = v1 - probe_base
print(f"drop_caches={drop_ok} events={n_ev} emitted={emitted} vmstat_delta={delta} "
      f"probe_base={probe_base}({base_src}) [{v0}->{v1}] stats_major_sum={stats_mf} "
      f"user_faults(tracepoint)={user_faults} page_faults_records={pfrec} "
      f"pf_mode={mode} vmstat_ok={vmstat_ok} bad_labels={bad_labels}")
# 硬不变量：末读 ≤ V1、差值链从基线起 → 发射 ≤ delta；内部一致 emitted==stats 和；
# 语义护栏：事件必须 source=proc-vmstat+degraded（绝不冒充 per-pid major）；
# vmstat_ok 必须为 True（至少一个窗口且读取成功——探针没出窗口即失败）。
ok = (emitted <= delta and emitted == stats_mf and bad_labels == 0 and vmstat_ok is True)
# 覆盖度：delta 只剩探针存活期负载 + 停探针后的空闲尾段（末窗已 flush），
# 发射应占主体——0.5× 下界捕获窗口链断裂/漏窗类系统性漏计。
if delta > 0:
    ok = ok and emitted > 0 and emitted >= delta * 0.5
else:
    ok = ok and emitted == 0   # 无 major 时绝不允许凭空发射（tracepoint 冒充）
print("RESULT=" + ("PASS" if ok else "FAIL"))
PY
	if grep -q '^RESULT=PASS$' "$OUT_DIR/vfs-reconcile.txt"; then
		ok "vfs 对账通过（$(grep '^drop_caches=' "$OUT_DIR/vfs-reconcile.txt" | tail -1)）"
	else
		bad "vfs 对账失败（详见 $OUT_DIR/vfs-reconcile.txt）：$(grep -E '^(drop_caches=|RESULT)' "$OUT_DIR/vfs-reconcile.txt" | tr '\n' ' ')"
	fi
}

# ================= 场景 irq（#48） =================
scenario_irq() {
	say "-- scenario irq（IRQ/SoftIRQ 发射 vs /proc 增量对账）"
	local int0="$OUT_DIR/interrupts.before" int1="$OUT_DIR/interrupts.after"
	local sq0="$OUT_DIR/softirqs.before"   sq1="$OUT_DIR/softirqs.after"
	[ -r /proc/interrupts ] && [ -r /proc/softirqs ] || { skipped "irq：/proc/interrupts 或 /proc/softirqs 不可读"; return; }
	cp /proc/interrupts "$int0"; cp /proc/softirqs "$sq0"

	start_sensor irq irq_wakeup || return
	# 负载：loopback ping 洪泛（NET_RX/TIMER 软中断）+ 磁盘写（BLOCK 软中断
	# 与 virtio/磁盘硬中断）。ping 缺失时仅靠定时器/磁盘中断。
	if command -v ping >/dev/null 2>&1; then
		ping -f -w "$DURATION" 127.0.0.1 > /dev/null 2>&1 &
		local PING_PID=$!
	else
		local PING_PID=""
		say "  WARN: 无 ping，软中断负载降级为磁盘 IO + 定时器"
	fi
	local end=$((SECONDS + DURATION))
	while [ $SECONDS -lt $end ]; do
		dd if=/dev/zero of="$OUT_DIR/irq-load.tmp" bs=1M count=4 conv=fsync status=none 2>/dev/null
	done
	[ -n "$PING_PID" ] && wait "$PING_PID" 2>/dev/null
	flush_windows
	stop_sensor
	cp /proc/interrupts "$int1"; cp /proc/softirqs "$sq1"

	python3 - "$OUT_DIR/sensor-irq.jsonl" "$int0" "$int1" "$sq0" "$sq1" >> "$OUT_DIR/irq-reconcile.txt" 2>&1 <<'PY'
import json, re, sys
path, i0, i1, s0, s1 = sys.argv[1:6]

def irq_deltas(a, b):
    def rows(t):
        out = {}
        for line in open(t, errors="replace"):
            m = re.match(r"\s*(\d+):\s+(.*)$", line)
            if not m:
                continue
            nums = []
            for tok in m.group(2).split():
                if tok.isdigit():
                    nums.append(int(tok))
                else:
                    break
            out[int(m.group(1))] = sum(nums)
        return out
    ra, rb = rows(a), rows(b)
    return {k: rb.get(k, 0) - ra.get(k, 0) for k in rb}

def soft_deltas(a, b):
    def rows(t):
        out = {}
        for line in open(t, errors="replace"):
            m = re.match(r"\s*([A-Za-z0-9_]+):\s+(.*)$", line)
            if m:
                out[m.group(1)] = sum(int(x) for x in m.group(2).split() if x.isdigit())
        return out
    ra, rb = rows(a), rows(b)
    return {k: rb.get(k, 0) - ra.get(k, 0) for k in rb}

irq_delta = irq_deltas(i0, i1)
soft_delta = soft_deltas(s0, s1)

# 发射侧：直方图批次 labels.count 按 irq / type 聚合（仅 top-K 窗口在场）。
em_irq, em_soft = {}, {}
entries = exits = no_start = trunc = oor = 0
for line in open(path, errors="replace"):
    try:
        o = json.loads(line)
    except Exception:
        continue
    if o.get("record") == "irq.stats":
        entries += int(o.get("entries", 0)); exits += int(o.get("exits", 0))
        no_start += int(o.get("exits_no_start", 0)); trunc += int(o.get("truncated", 0))
        oor += int(o.get("out_of_range", 0))
    kind = o.get("kind")
    if kind == "irq.hardirq":
        lab = o.get("labels") or {}
        em_irq[str(lab.get("irq"))] = em_irq.get(str(lab.get("irq")), 0) + int(lab.get("count", 0))
    elif kind == "irq.softirq":
        lab = o.get("labels") or {}
        em_soft[str(lab.get("type"))] = em_soft.get(str(lab.get("type")), 0) + int(lab.get("count", 0))

fails, warns, infos = [], [], []
# softirq：逐 vec 硬对账（trace 与 /proc 同源于 __do_softirq 每 vec 一次）。
for t, e in sorted(em_soft.items()):
    d = soft_delta.get(t, soft_delta.get(t.upper(), None))
    if d is None and t.startswith("vec"):
        d = None  # /proc 无对应行（内核 vec 超出名称表）——记信息
    if d is None:
        infos.append(f"softirq {t}: 发射 {e}，/proc 无对应行（覆盖外）")
        continue
    if e > d:
        fails.append(f"softirq {t}: 发射 {e} > /proc 增量 {d}（重复计数）")
    else:
        infos.append(f"softirq {t}: 发射 {e} ≤ 增量 {d}（gap {d-e}）")
# hardirq：可匹配数字行的逐 IRQ 对账；共享中断线粒度差给 WARN 区间。
unmatched = []
for k, e in sorted(em_irq.items(), key=lambda kv: -kv[1]):
    try:
        ki = int(k)
    except ValueError:
        unmatched.append(f"irq {k!r}: 发射 {e}（非数字标签，记信息）")
        continue
    if ki not in irq_delta:
        unmatched.append(f"irq {k}: 发射 {e}（IPI/非数字行匹配不到，记信息）")
        continue
    d = irq_delta[ki]
    if e <= d:
        infos.append(f"irq {k}: 发射 {e} ≤ 增量 {d}（gap {d-e}）")
    elif e <= 2 * d + 8:
        warns.append(f"irq {k}: 发射 {e} 略超增量 {d}（共享中断线按 action 计 vs /proc 按中断计？）")
    else:
        fails.append(f"irq {k}: 发射 {e} ≫ 增量 {d}（重复计数）")
# 总量与覆盖。
soft_total_e = sum(em_soft.values()); soft_total_d = sum(soft_delta.values())
irq_total_e = sum(em_irq.values()); irq_total_d = sum(irq_delta.values())
if soft_total_e == 0:
    fails.append("softirq 发射总量为 0（探针未出数）")
if irq_total_e == 0:
    warns.append("hardirq 发射总量为 0（top-K/窗口内无匹配行？）")
if soft_total_e > soft_total_d:
    fails.append(f"softirq 发射总量 {soft_total_e} > /proc 总增量 {soft_total_d}")
if irq_total_e > irq_total_d + 16:
    warns.append(f"hardirq 发射总量 {irq_total_e} 略超数字行总增量 {irq_total_d}（IPI 等非数字行未入分母）")

print(f"entries={entries} exits={exits} no_start={no_start} truncated={trunc} out_of_range={oor}")
print(f"softirq total emitted={soft_total_e} delta={soft_total_d}; hardirq emitted={irq_total_e} numeric_delta={irq_total_d}")
for x in infos: print("INFO  " + x)
for x in warns: print("WARN  " + x)
for x in unmatched: print("INFO  " + x)
for x in fails: print("FAIL  " + x)
print("RESULT=" + ("PASS" if not fails else "FAIL"))
PY
	# 对账文件里的 WARN 行计入总 WARN（不判失败）。
	local wn
	wn="$(grep -c '^WARN ' "$OUT_DIR/irq-reconcile.txt" 2>/dev/null || true)"
	WARN_N=$((WARN_N + ${wn:-0}))
	if grep -q '^RESULT=PASS$' "$OUT_DIR/irq-reconcile.txt"; then
		ok "irq 对账通过（$(grep '^entries=' "$OUT_DIR/irq-reconcile.txt" | tail -1)）"
	else
		bad "irq 对账失败（详见 $OUT_DIR/irq-reconcile.txt）：$(grep '^FAIL' "$OUT_DIR/irq-reconcile.txt" | tr '\n' '; ')"
	fi
}

# ================= 场景 offcpu（manage#17） =================
scenario_offcpu() {
	say "-- scenario offcpu（可控阻塞 sleep + wait_class/ctxt_switches/schedstat 对账）"
	local sleeper_py="$OUT_DIR/offcpu-sleeper.py" pidfile="$OUT_DIR/offcpu-sleeper.pid"
	cat > "$sleeper_py" <<'PY'
import os, sys, time
sys.stdout.write("%d\n" % os.getpid())
sys.stdout.flush()
end = time.time() + float(sys.argv[1])
while time.time() < end:
    time.sleep(0.2)  # clock_nanosleep：>10ms 阈值的可中断等待，wait_class=interruptible
PY
	# 负载总时长 = DURATION + flush(2×INTERVAL+2) + 余量，保证 V1 快照时进程仍存活
	# （ctxt_switches/schedstat 是进程出生起累计的计数器，出生即基线，无需 V0）
	python3 "$sleeper_py" "$((DURATION + 2 * INTERVAL_EFFECTIVE + 6))" > "$pidfile" 2>/dev/null &
	SLEEPER_PID=$!
	LOAD_PIDS="$LOAD_PIDS $SLEEPER_PID"
	local pid="" i=0
	while [ $i -lt 15 ]; do
		pid="$(head -n 1 "$pidfile" 2>/dev/null | tr -cd '0-9')"
		[ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && break
		sleep 1
		i=$((i + 1))
	done
	if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
		skipped "offcpu：sleeper 负载进程未能启动（python3 运行失败？）"
		return
	fi
	say "  sleeper pid=$pid（0.2s sleep 循环，阈值以上切出按 wait_class 聚合）"
	local sch0 csw0 ctxt0
	sch0="$(schedstat_delay "$pid")"
	csw0="$(ctxt_sw "$pid")"
	ctxt0="$(awk '/^ctxt /{print $2; exit}' /proc/stat 2>/dev/null)"

	start_sensor offcpu offcpu || return
	# 负载窗口：sleeper 自行跑满 DURATION+，这里只等窗口结束
	local end=$((SECONDS + DURATION))
	while [ $SECONDS -lt $end ]; do sleep 1; done
	flush_windows
	stop_sensor
	local sch1 csw1 ctxt1
	sch1="$(schedstat_delay "$pid")"
	csw1="$(ctxt_sw "$pid")"
	ctxt1="$(awk '/^ctxt /{print $2; exit}' /proc/stat 2>/dev/null)"

	python3 - "$OUT_DIR/sensor-offcpu.jsonl" "$pid" "$sch0" "$sch1" "$csw0" "$csw1" "$ctxt0" "$ctxt1" >> "$OUT_DIR/offcpu-reconcile.txt" 2>&1 <<'PY'
import json, sys
path, pid_s, sch0_s, sch1_s, csw0_s, csw1_s, ctxt0_s, ctxt1_s = sys.argv[1:9]
pid = int(pid_s)

def num(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return None

sch0, sch1 = num(sch0_s), num(sch1_s)
csw0, csw1 = num(csw0_s), num(csw1_s)
ctxt0, ctxt1 = num(ctxt0_s), num(ctxt1_s)
windows = counted = 0
wait_count, wait_ns = {}, {}
pid_count = pid_ns = 0
top_pids = set()
for line in open(path, errors="replace"):
    try:
        o = json.loads(line)
    except Exception:
        continue
    if o.get("record") == "offcpu.stats":
        windows += 1
        counted += int(o.get("counted", 0))
        for k, v in (o.get("wait_count") or {}).items():
            wait_count[k] = wait_count.get(k, 0) + int(v)
        for k, v in (o.get("wait_ns") or {}).items():
            wait_ns[k] = wait_ns.get(k, 0) + int(v)
    elif o.get("record") == "offcpu.top":
        for t in (o.get("top") or []):
            try:
                p = int(t.get("pid", -1))
            except (TypeError, ValueError):
                continue
            top_pids.add(p)
            if p == pid:
                pid_count += int(t.get("count", 0))
                pid_ns += int(t.get("total_ns", 0))
sch_d = (sch1 - sch0) if sch0 is not None and sch1 is not None else None
csw_d = (csw1 - csw0) if csw0 is not None and csw1 is not None else None
ctxt_d = (ctxt1 - ctxt0) if ctxt0 is not None and ctxt1 is not None else None
print(f"windows={windows} counted={counted} load_pid={pid} pid_count={pid_count} "
      f"pid_wait_ns={pid_ns} ctxt_sw_delta={csw_d} schedstat_rundelay_delta={sch_d} "
      f"global_ctxt_delta={ctxt_d} wait_count={wait_count} top_pids={len(top_pids)}")
fails = []
if windows == 0:
    fails.append("offcpu.stats 窗口为 0（探针未出数）")
if counted == 0:
    fails.append("counted=0（无计入阈值的 Off-CPU 样本）")
if wait_count.get("interruptible", 0) == 0:
    fails.append("wait_count[interruptible]=0（sleep 负载应产生可中断等待类）")
# 硬不变量（全局）：每个计入样本恰对应一次切出 → counted ≤ 全局上下文切换增量
# （/proc/stat ctxt，容差 64 吸收快照取时边界）。
if ctxt_d is not None and counted > ctxt_d + 64:
    fails.append(f"counted {counted} > /proc/stat ctxt 增量 {ctxt_d}+64（重复计数）")
if pid_count > 0:
    # per-pid 硬旁证：每个计入样本对应一次切出（≤ 该 pid 总切换增量）。
    if csw_d is not None and pid_count > csw_d + 4:
        fails.append(f"负载 pid 发射计数 {pid_count} > /proc/<pid>/status 上下文切换增量 {csw_d}（重复计数）")
    if pid_ns == 0:
        fails.append("负载 pid top 计数>0 但 wait_ns=0（内部不一致）")
else:
    print("WARN  负载 pid 未进 offcpu.top（top-K 按累计时长取前 10，长睡守护进程会占满；"
          "per-pid 对账降级为信息，全局 ctxt 判据仍生效）")
if sch_d is not None and sch_d == 0 and pid_count > 0 and pid_ns > 0:
    print("INFO  /proc/<pid>/schedstat run_delay 增量为 0（内核 schedstats 关闭）——观测面无数据")
elif sch_d is not None:
    # 口径说明（x86 矩阵 49646703882 FAIL 复盘）：run_delay = 可运行但未上
    # CPU 的排队时长，**自愿睡眠不计入**；offcpu wait_ns 是 schedule-out 到
    # sched-in 的全窗口。两者口径不同且不构成 ⊆ 关系，只留观测不判红——
    # 对账硬判由全局 ctxt 增量与 per-pid 切换增量承担。
    print(f"INFO  schedstat run_delay 增量 {sch_d} ns 仅含运行队列排队（自愿睡眠不计入），"
          f"与 offcpu wait_ns {pid_ns} 口径不同——观测面不判红")
for x in fails:
    print("FAIL  " + x)
print("RESULT=" + ("PASS" if not fails else "FAIL"))
PY
	local rc=$?
	if [ $rc -ne 0 ]; then
		bad "offcpu：对账解析错误（rc=$rc），见 $OUT_DIR/offcpu-reconcile.txt"
		return
	fi
	if grep -q '^RESULT=PASS$' "$OUT_DIR/offcpu-reconcile.txt"; then
		ok "offcpu 对账通过（$(grep '^windows=' "$OUT_DIR/offcpu-reconcile.txt" | tail -1)）"
	else
		bad "offcpu 对账失败（详见 $OUT_DIR/offcpu-reconcile.txt）：$(grep '^FAIL' "$OUT_DIR/offcpu-reconcile.txt" | tr '\n' '; ')"
	fi
}

# ================= 场景 tcp（manage#17） =================
scenario_tcp() {
	say "-- scenario tcp（回环自建 TCP 收发制造重传 + TcpRetransSegs 差分对账）"
	local snmp0="$OUT_DIR/tcp-snmp.before" snmp1="$OUT_DIR/tcp-snmp.after"
	local nstat0="$OUT_DIR/tcp-nstat.before" nstat1="$OUT_DIR/tcp-nstat.after"
	cp /proc/net/snmp "$snmp0" 2>/dev/null || { skipped "tcp：/proc/net/snmp 不可读"; return; }
	if command -v nstat >/dev/null 2>&1; then
		nstat -az > "$nstat0" 2>/dev/null
	else
		: > "$nstat0"
	fi
	NETEM_APPLIED=0
	local mode="syn-overflow"
	if command -v tc >/dev/null 2>&1 &&
	   tc qdisc replace dev lo root netem loss 20% delay 10ms 2>/dev/null; then
		NETEM_APPLIED=1
		mode="netem-loss"
		say "  netem: lo loss=20% delay=10ms（丢包驱动 RTO 数据重传）"
	else
		say "  WARN: tc/sch_netem 不可用——回退 listen backlog 溢出（SYN 丢弃→客户端 SYN 重传，起步 RTO 1s）"
	fi

	start_sensor tcp tcp_retrans || return
	local load_py="$OUT_DIR/tcp-load.py" tlog="$OUT_DIR/tcp-load.log"
	cat > "$load_py" <<'PY'
import socket, sys, threading, time

DUR = float(sys.argv[1])
stop = time.time() + DUR

# 服务端 backlog=1 + 慢 accept/慢读：
#   - accept 队列溢出 → 内核丢 SYN → 客户端 SYN 重传（tcp_retransmit_skb 路径）；
#   - 慢读收紧收窗 + netem 丢包 → 发送端 RTO 数据重传。
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
port = srv.getsockname()[1]
srv.listen(1)
print("port=%d" % port, flush=True)

def server():
    srv.settimeout(0.5)
    while time.time() < stop:
        try:
            c, _ = srv.accept()
        except OSError:
            continue
        c.settimeout(0.3)
        try:
            while time.time() < stop:
                if not c.recv(65536):
                    break
                time.sleep(0.05)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

def writer():
    while time.time() < stop:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 536)  # 小 MSS：重传 skb ≈ 1 段
            s.settimeout(2)
            s.connect(("127.0.0.1", port))
            payload = b"x" * 4096
            while time.time() < stop:
                s.sendall(payload)
        except OSError:
            time.sleep(0.05)
        finally:
            try:
                s.close()
            except OSError:
                pass

def stomper():
    while time.time() < stop:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)  # ≥ 一次 SYN 重传间隔（1s）：提前 close 就不会再重传
        try:
            s.connect(("127.0.0.1", port))
            s.close()
        except OSError:
            pass
        time.sleep(0.02)

threads = [threading.Thread(target=writer, daemon=True) for _ in range(2)]
threads += [threading.Thread(target=stomper, daemon=True) for _ in range(8)]
threads.append(threading.Thread(target=server, daemon=True))
for t in threads:
    t.start()
# 阻塞 join：负载必须真的跑满窗口（守护线程尾随连接超时最多拖 3s）
for t in threads:
    t.join()
srv.close()
print("done", flush=True)
PY
	python3 "$load_py" "$DURATION" > "$tlog" 2>&1 &
	local TP=$!
	LOAD_PIDS="$LOAD_PIDS $TP"
	wait "$TP" 2>/dev/null
	say "  workload rc=$?（$(head -c 100 "$tlog" 2>/dev/null | tr '\n' ' ')）"
	flush_windows
	stop_sensor
	cp /proc/net/snmp "$snmp1" 2>/dev/null
	if command -v nstat >/dev/null 2>&1; then
		nstat -az > "$nstat1" 2>/dev/null
	else
		: > "$nstat1"
	fi
	if [ "$NETEM_APPLIED" = "1" ]; then
		tc qdisc del dev lo root 2>/dev/null || true
		NETEM_APPLIED=0
	fi

	python3 - "$OUT_DIR/sensor-tcp.jsonl" "$nstat0" "$nstat1" "$snmp0" "$snmp1" "$mode" >> "$OUT_DIR/tcp-reconcile.txt" 2>&1 <<'PY'
import json, sys
path, ns0f, ns1f, sm0f, sm1f, mode = sys.argv[1:7]

def nstat_val(f):
    try:
        for line in open(f, errors="replace"):
            p = line.split()
            if p and p[0] == "TcpRetransSegs":
                return int(p[1])
    except OSError:
        pass
    return None

def snmp_val(f):
    hdr = None
    try:
        for line in open(f, errors="replace"):
            p = line.split()
            if len(p) > 1 and p[0] == "Tcp:":
                if hdr is None:
                    hdr = p[1:]
                else:
                    for i, name in enumerate(hdr):
                        if name == "RetransSegs" and i < len(p) - 1:
                            return int(p[i + 1])
    except OSError:
        pass
    return None

v0, v1 = nstat_val(ns0f), nstat_val(ns1f)
src = "nstat"
if v0 is None or v1 is None:
    v0, v1 = snmp_val(sm0f), snmp_val(sm1f)
    src = "proc-net-snmp"
emitted = windows = attributed = unattributed = 0
for line in open(path, errors="replace"):
    try:
        o = json.loads(line)
    except Exception:
        continue
    if o.get("kind") == "net.tcp_retrans":
        windows += 1
        emitted += int(float(o.get("value", 0) or 0))
        lab = o.get("labels") or {}
        attributed += int(lab.get("retrans_attributed", 0) or 0)
        unattributed += int(lab.get("retrans_unattributed", 0) or 0)
delta = (v1 - v0) if (v0 is not None and v1 is not None) else None
print(f"mode={mode} retrans_src={src} events={windows} emitted={emitted} "
      f"retrans_segs_delta={delta} [{v0}->{v1}] "
      f"attributed={attributed} unattributed={unattributed}")
fails = []
if delta is None:
    fails.append("TcpRetransSegs 基线缺失（nstat 与 /proc/net/snmp 均不可读）")
if windows == 0:
    fails.append("net.tcp_retrans 事件为 0（探针未出窗口）")
if emitted == 0:
    fails.append("发射重传计数为 0（负载未产生重传或探针漏计）")
# 粒度容差（实测锚定，linuxkit 7.0.14 netem loss=20% 负载：发射 392 / SNMP 329）：
# tracepoint 还覆盖 SYN-ACK 重传等不计入 TcpRetransSegs 的路径，且是全机口径、
# SNMP 是 netns 口径——上界 1.5×+128 容差吸收路径差与跨 netns 噪声；探针若
# 逐事件重复计数（≈2×），上界必红。
if delta is not None and emitted > delta * 1.5 + 128:
    fails.append(f"发射 {emitted} > TcpRetransSegs 增量 {delta}×1.5+128（重复计数）")
if delta is not None and delta > 0 and emitted < delta * 0.1:
    fails.append(f"发射 {emitted} ≪ 增量 {delta}（增量主要来自探针窗口外，覆盖度不足）")
for x in fails:
    print("FAIL  " + x)
print("RESULT=" + ("PASS" if not fails else "FAIL"))
PY
	local rc=$?
	if [ $rc -ne 0 ]; then
		bad "tcp：对账解析错误（rc=$rc），见 $OUT_DIR/tcp-reconcile.txt"
		return
	fi
	if grep -q '^RESULT=PASS$' "$OUT_DIR/tcp-reconcile.txt"; then
		ok "tcp 对账通过（$(grep '^mode=' "$OUT_DIR/tcp-reconcile.txt" | tail -1)）"
	else
		bad "tcp 对账失败（详见 $OUT_DIR/tcp-reconcile.txt）：$(grep '^FAIL' "$OUT_DIR/tcp-reconcile.txt" | tr '\n' '; ')"
	fi
}

# ================= 场景 reclaim（manage#17） =================
scenario_reclaim() {
	say "-- scenario reclaim（cgroup memory.max 压低 + 页缓存抖动 → 直接回收 + pgscan 差分对账）"
	local CG
	CG="$(cg_setup reclaim 41943040)"   # 40 MiB
	if [ -z "$CG" ]; then
		skipped "reclaim：cgroup memory 控制器不可用（v2 未委托 memory 且无 v1 memory 挂载）"
		return
	fi
	CG_CLEANUP="$CG_CLEANUP $CG"
	local cgver="${CG%%:*}" cgdir="${CG#*:}"
	local procs_file="cgroup.procs"
	[ "$cgver" = "v1" ] && procs_file="tasks"
	say "  cgroup=$cgdir ($cgver, memory.max=40MiB)"
	local ms0="$OUT_DIR/reclaim-memstat.before" ms1="$OUT_DIR/reclaim-memstat.after"
	local me0="$OUT_DIR/reclaim-memevents.before" me1="$OUT_DIR/reclaim-memevents.after"
	cp "$cgdir/memory.stat" "$ms0" 2>/dev/null
	[ -f "$cgdir/memory.events" ] && cp "$cgdir/memory.events" "$me0" 2>/dev/null

	start_sensor reclaim reclaim_skbdrop || return
	local victim_py="$OUT_DIR/reclaim-victim.py" vlog="$OUT_DIR/reclaim-victim.log"
	cat > "$victim_py" <<'PY'
import os, sys, time
cgdir, procs_name, dur, path = sys.argv[1], sys.argv[2], float(sys.argv[3]), sys.argv[4]
with open(os.path.join(cgdir, procs_name), "w") as f:
    f.write(str(os.getpid()))  # 自迁移进测试 cgroup：页缓存记账归属正确
# 写 64MiB 页缓存（记账进本 cgroup，40MiB 上限必然溢出→回收），随后循环重读制造抖动
chunk = bytes(1048576)
with open(path, "wb") as f:
    for _ in range(64):
        f.write(chunk)
data = open(path, "rb")
end = time.time() + dur
with data:
    while time.time() < end:
        data.seek(0)
        while time.time() < end:
            if not data.read(1048576):
                break
print("done", flush=True)
PY
	python3 "$victim_py" "$cgdir" "$procs_file" "$DURATION" "$OUT_DIR/reclaim-churn.bin" > "$vlog" 2>&1 &
	local VP=$!
	LOAD_PIDS="$LOAD_PIDS $VP"
	wait "$VP" 2>/dev/null
	say "  victim rc=$?（$(head -c 80 "$vlog" 2>/dev/null | tr '\n' ' ')）"
	flush_windows
	stop_sensor
	cp "$cgdir/memory.stat" "$ms1" 2>/dev/null
	[ -f "$cgdir/memory.events" ] && cp "$cgdir/memory.events" "$me1" 2>/dev/null
	cg_teardown "$CG"

	python3 - "$OUT_DIR/sensor-reclaim.jsonl" "$cgver" "$ms0" "$ms1" "$me0" "$me1" >> "$OUT_DIR/reclaim-reconcile.txt" 2>&1 <<'PY'
import json, sys
path, ver, ms0f, ms1f, me0f, me1f = sys.argv[1:7]

def stat_val(f, key):
    try:
        for line in open(f, errors="replace"):
            p = line.split()
            if p and p[0] == key:
                return int(p[1])
    except OSError:
        pass
    return None

pg0, pg1 = stat_val(ms0f, "pgscan"), stat_val(ms1f, "pgscan")
ev0 = stat_val(me0f, "max") if me0f else None
ev1 = stat_val(me1f, "max") if me1f else None
ends = begins = memcg_begins = ends_no_begin = 0
samples = hwindows = 0
scopes = set()
for line in open(path, errors="replace"):
    try:
        o = json.loads(line)
    except Exception:
        continue
    rec = o.get("record")
    if o.get("kind") == "memory.direct_reclaim" and rec is None:
        lab = o.get("labels") or {}
        if lab.get("scope"):
            scopes.add(lab["scope"])
    elif rec == "histogram" and o.get("kind") == "memory.direct_reclaim":
        # 桶计数是累计值：样本总数 = 最后一桶的 count
        b = (o.get("histogram") or {}).get("buckets") or []
        if b:
            hwindows += 1
            samples += int(b[-1].get("count", 0) or 0)
    elif rec == "reclaim.stats":
        begins += int(o.get("begins", 0) or 0)
        memcg_begins += int(o.get("memcg_begins", 0) or 0)
        ends += int(o.get("ends", 0) or 0)
        ends_no_begin += int(o.get("ends_no_begin", 0) or 0)
        if o.get("scope"):
            scopes.add(o["scope"])
pg_d = (pg1 - pg0) if (pg0 is not None and pg1 is not None) else None
max_d = (ev1 - ev0) if (ev0 is not None and ev1 is not None) else None
print(f"cgroup={ver} begins={begins} memcg_begins={memcg_begins} ends={ends} "
      f"ends_no_begin={ends_no_begin} scopes={sorted(scopes)} "
      f"hist_windows={hwindows} hist_samples={samples} "
      f"pgscan_delta={pg_d} [{pg0}->{pg1}] memory_events_max_delta={max_d}")
fails = []
if ends == 0:
    fails.append("reclaim ends=0（窗口内无直接回收完成事件）")
if samples == 0:
    fails.append("memory.direct_reclaim 直方图样本为 0")
if pg_d is None:
    fails.append("cgroup memory.stat pgscan 基线缺失（旁证不可用）")
elif pg_d == 0:
    fails.append("pgscan 增量为 0（系统侧未见回收扫描）")
elif samples > pg_d * 2 + 256:
    # 样本=回收完成尝试（≤pgscan：每次尝试至少扫 1 页为常态）；×2+256 容差
    # 吸收零扫描尝试（无可回收页立即返回）与跨 cgroup 回收噪声（发射是全机
    # 口径、pgscan 只记本 cgroup）。
    fails.append(f"直方图样本 {samples} > pgscan 增量 {pg_d}×2+256（重复计数或跨 cgroup 噪声超容差）")
if max_d is not None:
    print(f"INFO  memory.events max 增量 {max_d}（限额命中次数）")
for x in fails:
    print("FAIL  " + x)
print("RESULT=" + ("PASS" if not fails else "FAIL"))
PY
	local rc=$?
	if [ $rc -ne 0 ]; then
		bad "reclaim：对账解析错误（rc=$rc），见 $OUT_DIR/reclaim-reconcile.txt"
		return
	fi
	if grep -q '^RESULT=PASS$' "$OUT_DIR/reclaim-reconcile.txt"; then
		ok "reclaim 对账通过（$(grep '^cgroup=' "$OUT_DIR/reclaim-reconcile.txt" | tail -1)）"
	else
		bad "reclaim 对账失败（详见 $OUT_DIR/reclaim-reconcile.txt）：$(grep '^FAIL' "$OUT_DIR/reclaim-reconcile.txt" | tr '\n' '; ')"
	fi
}

# ================= 场景 profile（manage#17） =================
scenario_profile() {
	say "-- scenario profile（CPU 忙循环采样 + 符号化样本判据）"
	local ksyms_usable=0
	local knonzero
	knonzero="$(awk '$1 != "0000000000000000" && $1 != "0" {c++} END {print c + 0}' /proc/kallsyms 2>/dev/null || echo 0)"
	case "$knonzero" in ''|*[!0-9]*) knonzero=0 ;; esac
	if [ "$knonzero" -gt 0 ]; then
		ksyms_usable=1
		say "  kallsyms 可用（非 0 地址符号 ${knonzero} 个——内核符号层参与判定）"
	else
		say "  WARN: kallsyms 受限（kptr_restrict）——符号化层只记信息，标注待真实内核档验证"
	fi

	start_sensor profile profile_oncpu -profile-duration "${DURATION}s" || return
	# 负载：python/bash 用户态忙循环 + dd 内核态循环（zero→null 页路径），覆盖两种帧来源
	python3 -c "
import time
e = time.time() + $DURATION
while time.time() < e:
    pass
" 2>/dev/null &
	local P1=$!
	(
		end=$((SECONDS + DURATION))
		while [ $SECONDS -lt $end ]; do :; done
	) 2>/dev/null &
	local P2=$!
	dd if=/dev/zero of=/dev/null bs=1M 2>/dev/null &
	local P3=$!
	LOAD_PIDS="$LOAD_PIDS $P1 $P2 $P3"
	say "  busy loops: python($P1) bash($P2) dd($P3)"
	local end=$((SECONDS + DURATION + 1))
	while [ $SECONDS -lt $end ]; do sleep 1; done
	flush_windows
	stop_sensor
	kill "$P1" "$P2" "$P3" 2>/dev/null || true

	python3 - "$OUT_DIR/sensor-profile.jsonl" "$ksyms_usable" >> "$OUT_DIR/profile-reconcile.txt" 2>&1 <<'PY'
import json, sys
path, ksyms_usable = sys.argv[1], int(sys.argv[2])
ev_value = None
artifacts = 0
samples = folded_lines = truncated = lost = 0
symbolized_frames = raw_frames = 0
sym_label = dbg_quality = None
user_sym = None
for line in open(path, errors="replace"):
    try:
        o = json.loads(line)
    except Exception:
        continue
    if o.get("kind") == "profile.oncpu" and o.get("record") is None:
        v = o.get("value")
        ev_value = int(float(v)) if v is not None else None
        sym_label = (o.get("labels") or {}).get("symbolization")
    elif o.get("record") == "profile.artifact":
        artifacts += 1
        samples += int(o.get("samples", 0) or 0)
        folded_lines += int(o.get("folded_lines", 0) or 0)
        truncated += int(o.get("truncated_lines", 0) or 0)
        lost += int(o.get("lost", 0) or 0)
        dbg_quality = o.get("debuginfo_quality")
        user_sym = o.get("user_symbolization") or user_sym
        # folded 行 "frame;frame;frame count"：非 0x 原始地址的帧即已符号化
        for ln in (o.get("folded") or "").splitlines():
            chain = ln.rsplit(" ", 1)[0] if " " in ln else ln
            for fr in chain.split(";"):
                if not fr or fr == "(no stack)":
                    continue
                if fr.startswith("0x"):
                    raw_frames += 1
                else:
                    symbolized_frames += 1
print(f"event_value={ev_value} artifacts={artifacts} samples={samples} "
      f"folded_lines={folded_lines} truncated={truncated} lost={lost} "
      f"symbolized_frames={symbolized_frames} raw_frames={raw_frames} "
      f"symbolization={sym_label} debuginfo_quality={dbg_quality} kallsyms_usable={ksyms_usable}")
if user_sym:
    print("INFO  user_symbolization=" + json.dumps(user_sym, sort_keys=True))
print("INFO  符号化口径：内核帧 kallsyms（root 可读即用）；用户态帧 ELF/debuginfo"
      "（本环境无 debuginfod 不外呼，未解析帧按 0x 原始地址如实计数）。")
fails = []
if ev_value is None:
    fails.append("未见 profile.oncpu 事件（采样未产出）")
elif ev_value == 0:
    fails.append("profile.oncpu 事件 value=0（0 个采样样本）")
if artifacts == 0:
    fails.append("未见 profile.artifact 制品")
elif artifacts > 1:
    fails.append(f"profile.artifact 出现 {artifacts} 次（单次采样应为 1）")
elif ev_value is not None and ev_value != samples:
    fails.append(f"事件 value {ev_value} ≠ artifact samples {samples}（内部不一致）")
if artifacts > 0 and folded_lines == 0:
    fails.append("folded_lines=0（制品为空）")
if ksyms_usable:
    if symbolized_frames == 0:
        fails.append("kallsyms 可用但符号化帧数=0（符号化层失效）")
elif symbolized_frames == 0:
    print("WARN  kallsyms 受限——符号化层本环境不可判，只断言「采样到样本」层，待真实内核档验证")
for x in fails:
    print("FAIL  " + x)
print("RESULT=" + ("PASS" if not fails else "FAIL"))
PY
	local rc=$?
	if [ $rc -ne 0 ]; then
		bad "profile：对账解析错误（rc=$rc），见 $OUT_DIR/profile-reconcile.txt"
		return
	fi
	if grep -q '^RESULT=PASS$' "$OUT_DIR/profile-reconcile.txt"; then
		ok "profile 对账通过（$(grep '^event_value=' "$OUT_DIR/profile-reconcile.txt" | tail -1)）"
	else
		bad "profile 对账失败（详见 $OUT_DIR/profile-reconcile.txt）：$(grep '^FAIL' "$OUT_DIR/profile-reconcile.txt" | tr '\n' '; ')"
	fi
}

# ================= 场景 oom（manage#17） =================
scenario_oom() {
	say "-- scenario oom（cgroup memory.max=32MiB + anon 吃光 → OOM kill + memory.events 差分对账）"
	local CG
	CG="$(cg_setup oom 33554432 noswap)"   # 32 MiB，swap 限额压 0
	if [ -z "$CG" ]; then
		skipped "oom：cgroup memory 控制器不可用（v2 未委托 memory 且无 v1 memory 挂载）"
		return
	fi
	CG_CLEANUP="$CG_CLEANUP $CG"
	local cgver="${CG%%:*}" cgdir="${CG#*:}"
	local procs_file="cgroup.procs"
	[ "$cgver" = "v1" ] && procs_file="tasks"
	say "  cgroup=$cgdir ($cgver, memory.max=32MiB, swap 压 0)"
	local me0="$OUT_DIR/oom-events.before" me1="$OUT_DIR/oom-events.after"
	# v1 无 memory.events → 退 memory.failcnt（reconcile 按 oom_kill/oom/failcnt 依次取）
	if [ -f "$cgdir/memory.events" ]; then
		cp "$cgdir/memory.events" "$me0" 2>/dev/null
	else
		cp "$cgdir/memory.failcnt" "$me0" 2>/dev/null
	fi
	local cgino
	cgino="$(stat -c %i "$cgdir" 2>/dev/null || true)"

	start_sensor oom oom_events || return
	local victim_py="$OUT_DIR/oom-victim.py" vlog="$OUT_DIR/oom-victim.log"
	cat > "$victim_py" <<'PY'
import ctypes, os, sys
cgdir, procs_name = sys.argv[1], sys.argv[2]
try:
    ctypes.CDLL("libc.so.6").prctl(15, b"oom-eater", 0, 0, 0)  # PR_SET_NAME：标志性 comm
except OSError:
    pass
with open(os.path.join(cgdir, procs_name), "w") as f:
    f.write(str(os.getpid()))  # 自迁移进测试 cgroup
chunks = []
n = 0
while True:
    b = bytearray(1048576)  # 1MiB anon 块，逐页触碰直至触发 memcg OOM
    for i in range(0, 1048576, 4096):
        b[i] = 1
    chunks.append(b)
    n += 1
    if n % 64 == 0:
        import time
        time.sleep(0)  # 让出调度，避免饿死传感器事件排空
PY
	python3 "$victim_py" "$cgdir" "$procs_file" > "$vlog" 2>&1 &
	local VP=$!
	LOAD_PIDS="$LOAD_PIDS $VP"
	local end=$((SECONDS + DURATION + 60))
	while kill -0 "$VP" 2>/dev/null && [ "$SECONDS" -lt "$end" ]; do sleep 1; done
	if kill -0 "$VP" 2>/dev/null; then
		say "  WARN: victim 在 $((DURATION + 60))s 后仍存活（OOM 未触发？）——强杀，判据如实判定"
		kill -9 "$VP" 2>/dev/null || true
	fi
	wait "$VP" 2>/dev/null
	say "  victim exit rc=$?（137=SIGKILL 即 OOM kill 预期；log=$vlog）"
	flush_windows
	stop_sensor
	if [ -f "$cgdir/memory.events" ]; then
		cp "$cgdir/memory.events" "$me1" 2>/dev/null
	else
		cp "$cgdir/memory.failcnt" "$me1" 2>/dev/null
	fi
	cg_teardown "$CG"

	python3 - "$OUT_DIR/sensor-oom.jsonl" "$VP" "$cgino" "$me0" "$me1" "$cgver" >> "$OUT_DIR/oom-reconcile.txt" 2>&1 <<'PY'
import json, sys
path, pid_s, cgino_s, me0f, me1f, ver = sys.argv[1:7]
pid = int(pid_s)

def num(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return None

def stat_val(f, key):
    try:
        for line in open(f, errors="replace"):
            p = line.split()
            if p and p[0] == key:
                return int(p[1])
    except OSError:
        pass
    return None

def li(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return -1

cgino = num(cgino_s)
delta = None
delta_key = None
for k in ("oom_kill", "oom", "failcnt"):  # v2 memory.events → 老内核 → v1 failcnt
    a, b = stat_val(me0f, k), stat_val(me1f, k)
    if a is not None and b is not None:
        delta, delta_key = b - a, k
        break
events = matched = cg_match = 0
comms = set()
for line in open(path, errors="replace"):
    try:
        o = json.loads(line)
    except Exception:
        continue
    if o.get("kind") == "memory.oom":
        events += 1
        lab = o.get("labels") or {}
        c = str(lab.get("comm", ""))
        tc = str(lab.get("trigger_comm", ""))
        comms.add(c or tc)
        cg_ok = cgino is not None and li(lab.get("cgroup_id")) == cgino
        # victim 归属（任一命中即可）：comm / trigger_comm（victim 自触发时
        # current=victim）；pid/tgid（矩阵 VM 单 pidns 下脚本 pid == BPF pid）；
        # cgroup_id（测试 cgroup 独占 victim，命中即归属）。容器 pidns 下
        # BPF 上报宿主 pidns 的 pid、victim 已死 comm 补全不可得——此时
        # trigger_comm + cgroup_id 是仅存的可靠归属信号。
        if c == "oom-eater" or tc == "oom-eater" or li(lab.get("pid")) == pid or li(lab.get("tgid")) == pid or cg_ok:
            matched += 1
            if cg_ok:
                cg_match += 1
print(f"cgroup={ver} events={events} matched={matched} cgroup_id_match={cg_match} "
      f"{delta_key or 'counter'}_delta={delta} comms={sorted(comms)} cg_inode={cgino}")
fails = []
if matched == 0:
    fails.append(f"未见 victim（pid={pid}, comm/trigger_comm=oom-eater, cgroup_id={cgino}）的 memory.oom 事件")
elif events > matched:
    print("INFO  events>matched：存在非 victim 的 memory.oom 事件（pidns 口径差异或他者 OOM；"
          "victim 归属以 comm/trigger_comm/cgroup_id 为准）")
if delta is None:
    fails.append("memory.events/failcnt 基线缺失（旁证不可用）")
elif delta == 0:
    fails.append(f"{delta_key} 增量为 0（系统侧未见 OOM kill）")
elif matched > delta + 2:
    fails.append(f"victim 事件 {matched} > {delta_key} 增量 {delta}+2（重复计数）")
if cgino is None:
    print("WARN  cgroup inode 不可取——cgroup 归属未验证（降级为信息）")
elif matched > 0 and cg_match == 0:
    fails.append(f"事件 cgroup_id 与测试 cgroup inode {cgino} 不匹配（cgroup 归属错误）")
for x in fails:
    print("FAIL  " + x)
print("RESULT=" + ("PASS" if not fails else "FAIL"))
PY
	local rc=$?
	if [ $rc -ne 0 ]; then
		bad "oom：对账解析错误（rc=$rc），见 $OUT_DIR/oom-reconcile.txt"
		return
	fi
	if grep -q '^RESULT=PASS$' "$OUT_DIR/oom-reconcile.txt"; then
		ok "oom 对账通过（$(grep '^cgroup=' "$OUT_DIR/oom-reconcile.txt" | tail -1)）"
	else
		bad "oom 对账失败（详见 $OUT_DIR/oom-reconcile.txt）：$(grep '^FAIL' "$OUT_DIR/oom-reconcile.txt" | tr '\n' '; ')"
	fi
}

# ---- 主流程 ----
case "$PROBE" in
	blockio) scenario_blockio ;;
	vfs)     scenario_vfs ;;
	irq)     scenario_irq ;;
	offcpu)  scenario_offcpu ;;
	tcp)     scenario_tcp ;;
	reclaim) scenario_reclaim ;;
	profile) scenario_profile ;;
	oom)     scenario_oom ;;
	all)
		scenario_blockio
		scenario_vfs
		scenario_irq
		scenario_offcpu
		scenario_tcp
		scenario_reclaim
		scenario_profile
		scenario_oom
		;;
esac

say "== 结果: PASS=$PASS_N FAIL=$FAIL_N WARN=$WARN_N SKIP=$SKIP_N （证据: $OUT_DIR）"
[ -s "$ASSERT" ] && cat "$ASSERT"

# ---- 报告 sha256 对账清单（manage#17 验收：判据红绿可判并留报告 sha256 对账）----
# 覆盖 OUT_DIR 下全部证据文件（清单自身除外），排序固定 → 内容不变则清单不变；
# 清单自身的哈希打在 stdout，供 CI 日志/台账与 artifact 双向比对。
write_report_manifest() {
	local manifest="$OUT_DIR/report.sha256"
	# Linux 有 sha256sum；macOS 开发机回退 shasum。OUT_DIR 与文件名均由本脚本
	# 自建（无空格），xargs 按词展开安全。
	(
		cd "$OUT_DIR" || exit 1
		find . -maxdepth 1 -type f ! -name report.sha256 | LC_ALL=C sort | xargs sha256sum
	) > "$manifest" 2>/dev/null
	if [ ! -s "$manifest" ] && command -v shasum >/dev/null 2>&1; then
		(
			cd "$OUT_DIR" || exit 1
			find . -maxdepth 1 -type f ! -name report.sha256 | LC_ALL=C sort | xargs shasum -a 256
		) > "$manifest" 2>/dev/null
	fi
	[ -s "$manifest" ] || return 0
	local self=""
	if command -v sha256sum >/dev/null 2>&1; then
		self="$(awk '{print $1}' "$manifest" 2>/dev/null | sha256sum 2>/dev/null | awk '{print $1}')"
	elif command -v shasum >/dev/null 2>&1; then
		self="$(awk '{print $1}' "$manifest" 2>/dev/null | shasum -a 256 2>/dev/null | awk '{print $1}')"
	fi
	if [ -n "$self" ]; then
		say "== report.sha256 self-hash: $self（清单: $manifest）"
	fi
}
write_report_manifest

if [ "$FAIL_N" -gt 0 ]; then exit 1; fi
exit 0
