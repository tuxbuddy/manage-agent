#!/usr/bin/env bash
# compat-smoke.sh —— 发行版运行时冒烟（manage-agent#30），在目标发行版容器内执行。
#
# 覆盖（非仅安装）：
#   1. 安装：scripts/install.sh + systemd shim（容器内无 systemd，显式 shim
#      而不是静默跳过），校验安装布局；
#   2. 配置渲染：冒烟 config.yaml（HTTP 控制面指向桩控制面）随载荷带入，
#      以 agent 成功启动作为解析通过的证明；
#   3. 插件运行：os-monitor（读取 /proc，所有候选发行版容器都有）以
#      run_on_boot 拉起并经 SDK → agent → 桩控制面回传插件数据；
#   4. 注册链路：httpreport 向桩控制面 register / heartbeat。
#
# 断言机制：桩控制面把受理的请求写成标记文件，本脚本轮询断言
# REGISTER / HEARTBEAT / PLUGIN_DATA 三类标记在超时窗口内全部出现。
#
# 用法: compat-smoke.sh   （挂载约定见 compat-matrix.sh）
#   /smoke/ci       ro —— 仓库 scripts/ci/（本脚本）
#   /smoke/scripts  ro —— 仓库 scripts/（install.sh、manage-agent.service）
#   /smoke/bin      ro —— 预编译二进制（manage-agent、os_monitor、stub-control-plane）
#   /smoke/work     rw —— 冒烟载荷（config、插件配置）与产物（marks、日志）
set -uo pipefail

SMOKE_ROOT=/smoke
WORK=$SMOKE_ROOT/work
BIN=$SMOKE_ROOT/bin
SCRIPTS=$SMOKE_ROOT/scripts
STAGE=$WORK/stage

MARKS=$WORK/marks.log
AGENT_LOG=$WORK/agent.log
SMOKE_TIMEOUT_SEC=${SMOKE_TIMEOUT_SEC:-60}

log()  { echo "[compat-smoke] $*"; }
fail() { echo "[compat-smoke] FAIL: $*" >&2; exit 1; }

# --- 0. 显式能力探测（缺能力显式标注，不静默通过） -------------------------
[ "$(id -u)" -eq 0 ] || fail "must run as root (docker run defaults to root)"
command -v bash >/dev/null 2>&1 || fail "bash is required"
[ -f /proc/stat ] || fail "SKIP(reason): /proc unavailable in this environment (os-monitor needs it)"
[ -x "$BIN/manage-agent" ] || fail "manage-agent binary missing from /smoke/bin"
[ -x "$BIN/os_monitor" ] || fail "os_monitor binary missing from /smoke/bin"
[ -x "$BIN/stub-control-plane" ] || fail "stub-control-plane binary missing from /smoke/bin"

if [ -r /etc/os-release ]; then
    log "distro: $(grep -E '^(NAME|VERSION)=' /etc/os-release | tr '\n' ' ')"
fi
log "kernel: $(uname -r) arch: $(uname -m)"

# --- 1. 安装（install.sh + systemd shim） ---------------------------------
mkdir -p "$STAGE/plugins/os_monitor" "$STAGE/plugin-conf"
cd "$STAGE" || fail "cd stage"
cp "$BIN/manage-agent" ./manage-agent
cp "$WORK/config.yaml" ./config.yaml
cp "$SCRIPTS/manage-agent.service" ./manage-agent.service
cp "$BIN/os_monitor" plugins/os_monitor/os_monitor
cp "$WORK/app.conf.yml" plugins/os_monitor/app.conf.yml
cp "$WORK/os_monitor.yml" plugin-conf/os_monitor.yml

# systemd shim：容器内没有 systemd。装到独立目录并前置 PATH，install.sh 的
# daemon-reload/enable/start 全部落到 shim（显式记录，绝不假装有 systemd）。
mkdir -p /smoke-shim
cat > /smoke-shim/systemctl <<'SHIM'
#!/usr/bin/env bash
echo "[systemd-shim] systemctl $* (no systemd in container; explicit shim, #30)"
exit 0
SHIM
chmod +x /smoke-shim/systemctl
export PATH="/smoke-shim:$PATH"

# 最小镜像（rockylinux / openeuler / opencloudos）连 /etc/systemd/system 都没有，
# install.sh 会把 service 单元 cp 进去（set -e 即红）；ubuntu/debian 自带该目录，
# 所以此前只有这三条腿红。容器内没有 systemd，目录同样显式补齐，让 cp 落到
# 被 shim 接管的路径——不改 install.sh（真机上 systemd 必然存在）。
mkdir -p /etc/systemd/system

log "running install.sh"
bash "$SCRIPTS/install.sh" > "$WORK/install.log" 2>&1 || {
    fail "install.sh failed:
$(cat "$WORK/install.log")"
}
grep -q "systemd-shim" "$WORK/install.log" || true  # shim 输出经 install.sh 转发，不强依赖

# 安装布局校验。
[ -x /opt/manage-agent/manage-agent ] || fail "installed binary missing"
[ -f /opt/manage-agent/config.yaml ] || fail "installed config missing"
[ -f /etc/systemd/system/manage-agent.service ] || fail "service unit not installed"
[ -f /opt/manage-agent/plugin-conf/os_monitor.yml ] || fail "plugin conf not installed"
log "install phase OK (layout verified; systemd shimmed explicitly)"

# --- 2. 桩控制面 + agent 运行时 -------------------------------------------
rm -f "$MARKS"
"$BIN/stub-control-plane" -addr 127.0.0.1:18080 -marks "$MARKS" > "$WORK/stub.log" 2>&1 &
STUB_PID=$!
# 等桩监听（bash /dev/tcp 探测，避免依赖 curl 这类非必装工具）。
for i in $(seq 1 50); do
    (exec 3<>/dev/tcp/127.0.0.1/18080) 2>/dev/null && break
    [ "$i" = 50 ] && fail "stub control plane did not start"
    sleep 0.2
done
log "stub control plane up"

/opt/manage-agent/manage-agent -config /opt/manage-agent/config.yaml > "$AGENT_LOG" 2>&1 &
AGENT_PID=$!

# --- 3. 断言：注册 → 心跳 → 插件数据 ---------------------------------------
wait_mark() {
    local kind="$1" elapsed=0
    while [ "$elapsed" -lt "$SMOKE_TIMEOUT_SEC" ]; do
        if [ -f "$MARKS" ] && grep -q "^$kind" "$MARKS"; then
            log "mark seen: $kind (after ${elapsed}s)"
            return 0
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done
    echo "[compat-smoke] agent log tail:
$(tail -40 "$AGENT_LOG" 2>/dev/null)"
    echo "[compat-smoke] marks so far:
$(cat "$MARKS" 2>/dev/null)"
    fail "mark $kind not seen within ${SMOKE_TIMEOUT_SEC}s"
}
wait_mark REGISTER
wait_mark HEARTBEAT
wait_mark PLUGIN_DATA

log "all marks seen: register / heartbeat / plugin-data"
log "PASS: runtime smoke on $(grep -E '^NAME=' /etc/os-release 2>/dev/null | head -1 | cut -d= -f2)"

# --- 4. 清理 ---------------------------------------------------------------
kill "$AGENT_PID" "$STUB_PID" 2>/dev/null
wait 2>/dev/null
exit 0
