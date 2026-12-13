#!/usr/bin/env bash
# correctness-scenarios.sh — 真实内核正确性场景对账（manage-agent #46/#47/#48）
#
# 在「已构建传感器的 Linux 主机/容器（root）」上逐场景：
#   1) 快照 /proc 对账基线 V0；
#   2) 启动 ebpf_sensor 单探针，等 started 事件；
#   3) 跑负载 DURATION 秒；
#   4) 等 2×INTERVAL 让尾部窗口落盘 → 停探针 → 快照 V1（探针窗口 ⊆ [V0,V1]，
#      因此「发射计数 ≤ /proc 增量」是硬不变量，差值=探针窗口外事件+覆盖外
#      事件，逐项解释）；
#   5) 解析传感器 JSON Lines 输出对账，逐场景 PASS/FAIL。
#
# 接口（环境变量）：
#   SENSOR_BIN  ebpf_sensor 二进制路径（缺省：PATH 中 ebpf_sensor，其次
#               仓库相对路径 ../../bin/plugins/ebpf_sensor/ebpf_sensor）
#   PROBE       blockio | vfs | irq | all（默认 all）
#   DURATION    每场景负载秒数（默认 15）
#   INTERVAL    探针聚合窗口秒（默认 5，透传 ebpf_sensor -interval）
#   OUT_DIR     证据/输出目录（默认 ./correctness-scenarios-out）
#
# 退出码：0 = 全部 PASS（SKIP 不计失败）；1 = 至少一个 FAIL；
#         2 = 环境/用法错误（非 root、缺 python3、缺传感器二进制等）。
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
#
# 前置：root（BPF/tracefs/drop_caches）、python3、可写 OUT_DIR。
# 由 manage 仓 QEMU 内核矩阵在后续波次调用；也可手工运行。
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
warn() { note "WARN $*"; WARN_N=$((WARN_N+1)); }
skipped() { note "SKIP $*"; SKIP_N=$((SKIP_N+1)); }
die()  { say "ERROR: $*" >&2; exit 2; }

# ---- 前置检查 ----
[ "$(id -u)" -eq 0 ] || die "需要 root（BPF/tracefs/drop_caches）"
command -v python3 >/dev/null 2>&1 || die "需要 python3 做数值对账"
case "$PROBE" in
	blockio|vfs|irq|all) ;;
	*) die "PROBE 取值 blockio|vfs|irq|all，got: $PROBE" ;;
esac
case "$DURATION" in ''|*[!0-9]*) die "DURATION 需正整数秒" ;; esac
case "$INTERVAL" in ''|*[!0-9]*) die "INTERVAL 需正整数秒" ;; esac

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
start_sensor() { # $1 = -probe 短名；$2 = started 事件用的全名
	local full="$2"
	: > "$OUT_DIR/sensor-$1.jsonl"
	"$SENSOR_BIN" -probe "$1" -interval "${INTERVAL_EFFECTIVE}s" \
		-ttl "$((DURATION + 10*INTERVAL_EFFECTIVE + 60))s" \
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
			bad "探针 $full 启动失败/跳过：$(grep -o '"reason":"[^"]*"' "$OUT_DIR/sensor-$1.jsonl" 2>/dev/null | head -1)"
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

cleanup() {
	stop_sensor
	if [ -n "${LOOP_DEV:-}" ] && [ -b "${LOOP_DEV:-}" ]; then
		losetup -d "$LOOP_DEV" 2>/dev/null || true
	fi
}
trap cleanup EXIT

flush_windows() { sleep $(( 2 * INTERVAL_EFFECTIVE + 2 )); }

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

# ---- 主流程 ----
case "$PROBE" in
	blockio) scenario_blockio ;;
	vfs)     scenario_vfs ;;
	irq)     scenario_irq ;;
	all)
		scenario_blockio
		scenario_vfs
		scenario_irq
		;;
esac

say "== 结果: PASS=$PASS_N FAIL=$FAIL_N WARN=$WARN_N SKIP=$SKIP_N （证据: $OUT_DIR）"
[ -s "$ASSERT" ] && cat "$ASSERT"
if [ "$FAIL_N" -gt 0 ]; then exit 1; fi
exit 0
