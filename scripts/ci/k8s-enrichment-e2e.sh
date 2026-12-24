#!/usr/bin/env bash
# k8s-enrichment-e2e.sh —— ebpf-sensor CRI 容器关联的真实 K8s 联调 harness
# （manage-agent#63）。可重复执行的验收载体，不是一次性脚本：
#
#   1. kind 集群（kind/kubectl/docker 缺失 → 显式 SKIP 退出 0；
#      K8S_E2E_STRICT=1 时缺前置 = 硬失败，CI 用这个语义）；
#   2. 构建 linux 版 sensor 并装进 kind 节点（节点是 privileged 容器，
#      BPF/CRI socket 与真实节点同构）；
#   3. 节点内跑 sensor（-probe irq,reclaim —— irq 的 wakeup/migrations 与
#      容器富化标签，见 manage-plugins/ebpf-sensor/internal/probes/irq）；
#   4. 判据 1：长生命周期测试 pod → 断言事件 labels 出现
#      container_id(64-hex)/namespace/pod_name/pod_uid；
#   5. 判据 2：短生命周期测试 pod（负缓存补全窗口内命中）→ 同样断言；
#   6. 判据 3：无 CRI socket 的 plain 容器里跑 sensor → 断言 cri.status
#      显式降级（enabled=false），不猜、不伪造容器标签；
#   7. 清理：kind 集群 / 测试 pod / 残留容器（--keep 保留现场排障）。
#
# 用法: k8s-enrichment-e2e.sh [--dry-run] [--keep] [--cluster NAME]
#   --dry-run   打印完整执行计划后退出 0（bash -n / shellcheck / CI 预检用）
#   --keep      失败或成功都保留 kind 集群与现场
#   --cluster   kind 集群名（缺省 tuxbuddy-k8s-e2e，或 ${K8S_E2E_CLUSTER}）
#
# 退出码：0 = 断言通过或显式 SKIP；1 = 断言失败/执行错误。
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
CLUSTER="${K8S_E2E_CLUSTER:-tuxbuddy-k8s-e2e}"
NODE=""                       # kind 节点容器名，create 后确定
KEEP=0
DRY_RUN=0
STRICT="${K8S_E2E_STRICT:-0}"
WORK=""
SENSOR_HOST_PATH=""
PHASE_A_POD="burst-a"
PHASE_B_POD="burst-b"
NS_A="e2e-enrich-a"
NS_B="e2e-enrich-b"
# 测试 pod 的负载（python:3.12-alpine，判据 1/2 共用）：
#   判据 1/2 断言的是「事件 labels 携带 container_id/namespace/pod_name/
#   pod_uid」，当前（2026-12）irq 探针的三个富化入口全部是 Top-K 口径，
#   实测在 kind（7.0.14-linuxkit）上均无法被任何负载稳定命中——已作为
#   发现上报（详见 docs/k8s-enrichment-e2e.md「已知阻塞」）：
#     1) sched.migrations Top-K 按计数排序（最干净的入口），但 irq 探针
#        解析 sched_migrate_task 字段错位：该内核 comm 为 data_loc@8、
#        pid@12，探针按 comm[16]@8、pid@24 读 → pid 实为 dest_cpu，
#        Top-K 全是 0..11 的 CPU 号 —— 修好字段序后下面的「亲和性翻转」
#        负载（单 pid 每秒数千次迁移）即可让判据 1/2 翻绿；
#     2) sched.wakeup_latency Top-K 按总延迟排序：背景进程有慢性
#        ~1e9 ns/窗 的 count=1 极值，且探针把大量真实跨核唤醒判成
#        local（与原始 ftrace 对比 ~45% vs ~0.2%）——乒乓负载尽力而为；
#     3) memcg 直接回收在该内核不发射 mm_vmscan_direct_reclaim_begin
#        （已用 --memory 限额容器 + tracefs 直接实验证实），reclaim 富化
#        入口在 pod 限额下不可达；节点级全局回收又会先触发 kubelet 驱逐。
#   负载同时保留两条腿：亲和性翻转（迁移）+ CPU 钉住的管道乒乓（跨核唤醒）。
POD_LOAD=$(cat <<'WORKLOAD'
python3 - <<'PY'
import os
import time

cpus = sorted(os.sched_getaffinity(0)) or [0]
pairs = [(cpus[i], cpus[i + 1]) for i in range(0, min(8, len(cpus) - 1), 2)][:4]
if not pairs:
    pairs = [(cpus[0], cpus[0])]
print("workload cpus=", cpus, "pairs=", pairs, flush=True)

# 腿 1：亲和性翻转 → 每次切换强制 sched_migrate_task（按计数进 Top-K）。
if os.fork() == 0:
    flip = 0
    while True:
        flip += 1
        try:
            os.sched_setaffinity(0, {cpus[flip % len(cpus)]})
        except OSError:
            pass

# 腿 2：CPU 钉住的管道乒乓（一问一答）→ 高频跨核唤醒。
for cpu_a, cpu_b in pairs:
    r1, w1 = os.pipe()
    r2, w2 = os.pipe()
    if os.fork() == 0:
        os.close(w1)
        os.close(r2)
        try:
            os.sched_setaffinity(0, {cpu_b})
        except OSError:
            pass
        while True:
            try:
                os.write(w2, os.read(r1, 1))
            except OSError:
                os._exit(0)
    os.close(r1)
    os.close(w2)
    try:
        os.sched_setaffinity(0, {cpu_a})
    except OSError:
        pass
    if os.fork() == 0:
        while True:
            try:
                os.write(w1, b"x")
                os.read(r2, 1)
            except OSError:
                os._exit(0)
    os.close(w1)
    os.close(r2)

while True:
    time.sleep(3600)
PY
WORKLOAD
)
POD_LOAD_JSON=$(printf '%s' "$POD_LOAD" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')

log() { echo "[k8s-e2e] $*"; }
FAILURES=0   # 判据失败累计：判据 1/2/3 一次跑完再汇总退出码
fail() { echo "[k8s-e2e] FAIL: $*" >&2; exit 1; }
skip() {
    echo "[k8s-e2e] SKIP: $*"
    echo "[k8s-e2e] （真实 K8s 联调未执行；harness 可重复运行，装好前置后重跑即可）"
    exit 0
}
require_or_skip() { # <工具> <用途>
    if ! command -v "$1" >/dev/null 2>&1; then
        if [ "$STRICT" = "1" ]; then fail "缺少 $1（$2）；K8S_E2E_STRICT=1 不允许 SKIP"; fi
        skip "缺少 $1（$2）"
    fi
}

for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        --keep) KEEP=1 ;;
        --cluster=*) CLUSTER="${arg#--cluster=}" ;;
        --cluster) fail "--cluster 需要 =名字 形式" ;;
        *) fail "未知参数: ${arg}（支持 --dry-run / --keep / --cluster=NAME）" ;;
    esac
done

# --- 0) dry-run：打印执行计划（不碰 docker/kind） ---------------------------
if [ "$DRY_RUN" = "1" ]; then
    cat <<EOF
[k8s-e2e] dry-run 执行计划（集群名: ${CLUSTER}）:
  1. 前置检查: docker / kubectl / kind（缺失 → SKIP，K8S_E2E_STRICT=1 → FAIL）
  2. 构建: CGO_ENABLED=0 GOOS=linux GOARCH=<host> go build ./cmd/sensor（manage-plugins/ebpf-sensor 独立 module）
  3. kind create cluster --name $CLUSTER --wait 120s（已存在则复用）
  4. docker cp ebpf_sensor → ${CLUSTER}-control-plane:/usr/local/bin/
  5. 节点内启动: ebpf_sensor -probe irq,reclaim -interval 15s -ttl 900s（JSON Lines → /tmp/sensor.out）
  6. 判据 1: ns=$NS_A pod=$PHASE_A_POD 运行 ~45s（≥3 个采样窗）→ 断言
     labels 含 container_id(64hex)/namespace/pod_name/pod_uid
  7. 判据 2: 删除 A → ns=$NS_B pod=$PHASE_B_POD 短生命周期 ~22s（负缓存
     10s + 刷新 5s 补全窗口内）→ 同样断言
  8. 判据 3: plain busybox 容器（无 CRI socket）跑同一 sensor → 断言
     cri.status enabled=false 显式降级
  9. 清理: docker kill 残留容器 + pkill 节点内 sensor + kind delete cluster
     （--keep 时跳过 9，保留现场）
EOF
    exit 0
fi

# --- 1) 前置检查（缺失 → 显式 SKIP） ---------------------------------------
require_or_skip docker "kind 节点与降级用容器"
require_or_skip kubectl "测试 pod 与断言"
require_or_skip kind "集群生命周期"
if ! docker info >/dev/null 2>&1; then
    if [ "$STRICT" = "1" ]; then fail "docker daemon 不可用"; fi
    skip "docker daemon 不可用"
fi
require_or_skip go "构建 sensor"
require_or_skip python3 "JSON 断言"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/k8s-enrichment-e2e.XXXXXX")
SENSOR_HOST_PATH="$WORK/ebpf_sensor"
NODE="$CLUSTER-control-plane"
CREATED_CLUSTER=0

cleanup() {
    local code=$?
    set +e
    log "清理现场（保留=${KEEP}，退出码=${code}）"
    if [ "${code}" != "0" ] && [ -n "${WORK}" ] && [ -f "${WORK}/sensor.out" ]; then
        saved="${TMPDIR:-/tmp}/k8s-e2e-last-sensor.out"
        cp "${WORK}/sensor.out" "$saved" 2>/dev/null && \
            log "sensor 全量输出已留存: $saved"
    fi
    docker kill "$CLUSTER-cri-degrade" >/dev/null 2>&1
    docker rm -f "$CLUSTER-cri-degrade" >/dev/null 2>&1
    if [ -n "$NODE" ]; then
        docker exec "$NODE" pkill -f ebpf_sensor >/dev/null 2>&1
    fi
    if [ "$KEEP" = "1" ]; then
        log "--keep：保留 kind 集群 $CLUSTER 与工作目录 $WORK 供排障"
    else
        if [ "$CREATED_CLUSTER" = "1" ]; then
            kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
        fi
        rm -rf "$WORK"
    fi
    exit $code
}
trap cleanup EXIT

# --- 2) 构建 sensor（linux，架构跟随宿主 docker） ---------------------------
ARCH=$(uname -m)
case "$ARCH" in
    arm64|aarch64) GOARCH=arm64 ;;
    x86_64|amd64) GOARCH=amd64 ;;
    *) fail "不支持的架构: $ARCH" ;;
esac
log "构建 ebpf_sensor (linux/$GOARCH, CGO_ENABLED=0)"
PLUGINS_DIR="$(bash "$ROOT/scripts/fetch-plugins.sh")"
(cd "$PLUGINS_DIR/ebpf-sensor" && \
    CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" go build -trimpath \
        -o "$SENSOR_HOST_PATH" ./cmd/sensor)
[ -x "$SENSOR_HOST_PATH" ] || fail "sensor 构建产物不可执行"

# --- 3) kind 集群 ----------------------------------------------------------
if kind get clusters 2>/dev/null | grep -x "$CLUSTER" >/dev/null 2>&1; then
    log "复用已存在的 kind 集群 $CLUSTER"
else
    log "创建 kind 集群 ${CLUSTER}（~1-2 分钟）"
    kind create cluster --name "$CLUSTER" --wait 120s
    CREATED_CLUSTER=1
fi
kubectl get nodes -o wide || fail "集群节点未就绪"

# --- 4) 装载 sensor 进节点 -------------------------------------------------
log "安装 sensor 到节点 $NODE"
docker cp "$SENSOR_HOST_PATH" "$NODE:/usr/local/bin/ebpf_sensor"
docker exec "$NODE" chmod +x /usr/local/bin/ebpf_sensor

# --- 5) 节点内启动 sensor --------------------------------------------------
log "启动 sensor（-probe irq,reclaim，15s 窗，TTL 900s 兜底）"
docker exec "$NODE" pkill -f ebpf_sensor >/dev/null 2>&1 || true
docker exec "$NODE" sh -c \
    'rm -f /tmp/sensor.out /tmp/sensor.err; nohup /usr/local/bin/ebpf_sensor \
     -probe irq,reclaim -interval 15s -ttl 900s >/tmp/sensor.out 2>/tmp/sensor.err </dev/null & echo started'
sleep 3
docker exec "$NODE" sh -c 'test -s /tmp/sensor.out || { echo "--- sensor.err ---"; cat /tmp/sensor.err; exit 1; }' \
    || fail "sensor 未产生输出（见上方 sensor.err；常见原因：内核无 BTF/tracepoint、无 CAP_BPF）"

collect() { # <目标文件>
    docker exec "$NODE" cat /tmp/sensor.out >"$1" 2>/dev/null || true
}

# 断言：事件 labels 里出现完整的容器四元组（判据 1/2 共用）。
assert_labels() { # <sensor 输出文件> <pod> <namespace> <判据说明>
    python3 - "$1" "$2" "$3" "$4" <<'PY'
import json, sys

path, pod, ns, crit = sys.argv[1:5]
need = {"container_id", "namespace", "pod_name", "pod_uid"}
hits, degraded = [], []
for line in open(path, encoding="utf-8", errors="replace"):
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        obj = json.loads(line)
    except Exception:
        continue
    if obj.get("record") == "cri.status" and obj.get("enabled") is False:
        degraded.append(obj)
    labels = obj.get("labels") or {}
    if labels.get("pod_name") == pod and labels.get("namespace") == ns:
        hits.append(labels)

if not hits:
    print(f"[k8s-e2e] FAIL({crit}): {ns}/{pod} 没有任何带容器标签的事件", file=sys.stderr)
    sys.exit(1)
for labels in hits:
    missing = need - set(labels)
    if missing:
        print(f"[k8s-e2e] FAIL({crit}): 标签缺字段 {sorted(missing)}: {labels}", file=sys.stderr)
        sys.exit(1)
    cid, uid = labels["container_id"], labels["pod_uid"]
    if len(cid) != 64 or any(c not in "0123456789abcdef" for c in cid):
        print(f"[k8s-e2e] FAIL({crit}): container_id 非 64-hex: {cid}", file=sys.stderr)
        sys.exit(1)
    if len(uid) < 8:
        print(f"[k8s-e2e] FAIL({crit}): pod_uid 异常: {uid}", file=sys.stderr)
        sys.exit(1)
    print(f"[k8s-e2e] OK({crit}): {len(hits)} 条带标签事件; "
          f"container_id={cid[:12]}… namespace={ns} pod_name={pod} pod_uid={uid[:13]}…")
    sys.exit(0)
PY
}

diagnostics() {
    echo "----- 诊断：sensor 输出尾部 -----"
    tail -n 60 "$WORK/sensor.out" 2>/dev/null || true
    echo "----- 诊断：sensor stderr -----"
    docker exec "$NODE" sh -c 'tail -n 40 /tmp/sensor.err' 2>/dev/null || true
    echo "----- 诊断：cri.status / probe.status -----"
    docker exec "$NODE" sh -c \
        'grep -E "cri.status|probe.status" /tmp/sensor.out | tail -n 20' 2>/dev/null || true
    echo "----- 诊断：reclaim 事件（全量） -----"
    docker exec "$NODE" sh -c \
        'grep -c "memory.direct_reclaim" /tmp/sensor.out; \
         grep "memory.direct_reclaim" /tmp/sensor.out | head -n 5; \
         grep "reclaim.stats" /tmp/sensor.out | tail -n 8' 2>/dev/null || true
    echo "----- 诊断：kubectl -----"
    kubectl get pods -A -o wide 2>/dev/null || true
    echo "----- 诊断：测试 pod 日志（负载 CPU 可见性） -----"
    kubectl logs -n "$NS_A" "$PHASE_A_POD" 2>/dev/null | head -12 || true
    kubectl logs -n "$NS_B" "$PHASE_B_POD" 2>/dev/null | head -12 || true
    echo "----- 诊断：测试 pod 内 CPU 亲和性 -----"
    kubectl exec -n "$NS_A" "$PHASE_A_POD" -- sh -c \
        'echo nproc=$(nproc); for f in /proc/[0-9]*/status; do grep -H Cpus_allowed_list "$f" 2>/dev/null; done | head -20' \
        2>/dev/null || true
    kubectl exec -n "$NS_B" "$PHASE_B_POD" -- sh -c \
        'echo nproc=$(nproc); for f in /proc/[0-9]*/status; do grep -H Cpus_allowed_list "$f" 2>/dev/null; done | head -20' \
        2>/dev/null || true
    echo "----- 诊断：pod cgroup 限额与 scratch 增长 -----"
    for target in "$NS_A/$PHASE_A_POD" "$NS_B/$PHASE_B_POD"; do
        ns="${target%%/*}"
        pod="${target##*/}"
        kubectl exec -n "$ns" "$pod" -- sh -c \
            'echo "memory.max=$(cat /sys/fs/cgroup/memory.max 2>/dev/null)"; \
             echo "memory.high=$(cat /sys/fs/cgroup/memory.high 2>/dev/null)"; \
             echo "memory.current=$(cat /sys/fs/cgroup/memory.current 2>/dev/null)"; \
             ls -la /scratch 2>/dev/null' 2>/dev/null || true
    done
}

wait_pod_ready() { # <ns> <pod>
    kubectl wait --for=condition=Ready "pod/$2" -n "$1" --timeout=180s \
        || { diagnostics; fail "pod $1/$2 未就绪（镜像拉取失败？）"; }
}

# --- 6) 判据 1：长生命周期 pod 的容器标签 ----------------------------------
log "判据 1：长生命周期 pod（$NS_A/${PHASE_A_POD}，≥3 个采样窗）"
kubectl create namespace "$NS_A" --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $PHASE_A_POD
  namespace: $NS_A
  labels: {app: e2e-burst}
spec:
  restartPolicy: Never
  containers:
    - name: main
      image: python:3.12-alpine
      command: ["sh", "-c", $POD_LOAD_JSON]
EOF
wait_pod_ready "$NS_A" "$PHASE_A_POD"
log "负载已就绪，等待 45s（3×15s 采样窗）"
sleep 45
collect "$WORK/sensor.out"
if ! assert_labels "$WORK/sensor.out" "$PHASE_A_POD" "$NS_A" "判据1"; then
    diagnostics
    FAILURES=$((FAILURES + 1))
fi
kubectl delete pod "$PHASE_A_POD" -n "$NS_A" --wait=true --timeout=60s || true

# --- 7) 判据 2：短生命周期 pod（负缓存补全窗口内命中） ---------------------
log "判据 2：短生命周期 pod（$NS_B/${PHASE_B_POD}，负缓存 10s + 刷新 5s 窗口）"
sleep 3
kubectl create namespace "$NS_B" --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $PHASE_B_POD
  namespace: $NS_B
  labels: {app: e2e-burst}
spec:
  restartPolicy: Never
  containers:
    - name: main
      image: python:3.12-alpine
      command: ["sh", "-c", $POD_LOAD_JSON]
EOF
wait_pod_ready "$NS_B" "$PHASE_B_POD"
log "负载已就绪，等待 22s（首窗 15s 关闭时容器仍在负缓存补全窗口内）"
sleep 22
collect "$WORK/sensor.out"
if ! assert_labels "$WORK/sensor.out" "$PHASE_B_POD" "$NS_B" "判据2"; then
    diagnostics
    FAILURES=$((FAILURES + 1))
fi
kubectl delete pod "$PHASE_B_POD" -n "$NS_B" --wait=true --timeout=60s || true
kubectl delete namespace "$NS_A" "$NS_B" --wait=true --timeout=60s >/dev/null 2>&1 || true

# --- 8) 判据 3：CRI 不可达时显式降级 ---------------------------------------
log "判据 3：无 CRI socket 的 plain 容器 → cri.status 显式降级"
docker rm -f "$CLUSTER-cri-degrade" >/dev/null 2>&1 || true
docker run -d --name "$CLUSTER-cri-degrade" \
    -v "$SENSOR_HOST_PATH":/sensor:ro --tmpfs /run \
    busybox:1.37 sh -c 'exec /sensor -probe irq -interval 15s -ttl 10s' \
    >"$WORK/cri-degrade.cid" || fail "启动降级容器失败"
DEGRADE_ID=$(cat "$WORK/cri-degrade.cid")
# 轮询等 cri.status（sensor 启动即发射，通常 <2s）；上限 30s 后强杀。
degrade_seen=0
for _ in $(seq 1 60); do
    degrade_logs=$(docker logs "$DEGRADE_ID" 2>&1 || true)
    case "$degrade_logs" in
        *'"record":"cri.status"'*) degrade_seen=1; break ;;
    esac
    sleep 0.5
done
docker logs "$DEGRADE_ID" >"$WORK/cri-degrade.out" 2>&1 || true
echo "degrade container exit=$(docker inspect -f '{{.State.ExitCode}}' "$DEGRADE_ID" 2>/dev/null || echo unknown)" \
    >>"$WORK/cri-degrade.out" || true
docker rm -f "$DEGRADE_ID" >/dev/null 2>&1 || true
if [ "$degrade_seen" != "1" ]; then
    cat "$WORK/cri-degrade.out"
    log "FAIL(判据3): 降级容器未输出 cri.status"
    FAILURES=$((FAILURES + 1))
fi
set +e
python3 - "$WORK/cri-degrade.out" <<'PY'
import json, sys
ok = False
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        obj = json.loads(line)
    except Exception:
        continue
    if obj.get("record") == "cri.status" and obj.get("enabled") is False:
        print(f"[k8s-e2e] OK(判据3): cri.status 显式降级 reason={obj.get('reason')!r}")
        ok = True
        break
sys.exit(0 if ok else 1)
PY
CRI_RC=$?
set -e
if [ "$CRI_RC" -ne 0 ]; then
    log "FAIL(判据3): CRI 缺失未显式降级（enabled=false 缺失）"
    FAILURES=$((FAILURES + 1))
fi

if [ "$FAILURES" -gt 0 ]; then
    fail "$FAILURES 条判据未通过（详见上方 FAIL 行与诊断输出）"
fi
log "全部判据通过：真实 K8s 节点 CRI 关联联调 OK（kind=${CLUSTER}）"
