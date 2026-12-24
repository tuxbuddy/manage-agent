#!/usr/bin/env bash
# compat-matrix.sh —— 单个发行版镜像的运行时冒烟入口（manage-agent#30），
# 在 GitHub runner 上执行：预编译 linux/amd64 产物 → 渲染冒烟载荷 →
# docker run 进目标发行版容器执行 compat-smoke.sh。
#
# 用法: compat-matrix.sh <image>
# 镜像可拉取性由 docker pull 显式验证：pull 失败 = 该发行版腿红（显式失败，
# 而不是静默跳过）。国产发行版（openEuler / OpenCloudOS）镜像的可拉取性
# 同样交给 CI 实测——这是本单的刻意决策。
set -euo pipefail

IMAGE="${1:?usage: compat-matrix.sh <image>}"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BIN=$ROOT/compat/bin
WORK=$ROOT/compat/work

log() { echo "[compat-matrix] $*"; }

# --- 1. 预编译 linux/amd64 产物 --------------------------------------------
# agent 需要 cgo（internal/data 的 SQLite）：静态链接（netgo + -extldflags
# -static），消除 runner glibc 与目标发行版 glibc 的版本耦合。
mkdir -p "$BIN" "$WORK"
log "building manage-agent (linux/amd64, static cgo)"
CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
    go build -tags "osusergo netgo" -ldflags '-extldflags "-static"' \
    -o "$BIN/manage-agent" ./cmd/manage-agent

log "building os_monitor (linux/amd64, pure Go)"
PLUGINS_DIR="$(bash "$ROOT/scripts/fetch-plugins.sh")"
(cd "$PLUGINS_DIR/os-monitor" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -o "$BIN/os_monitor" .)

log "building stub control plane (linux/amd64, pure Go)"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -o "$BIN/stub-control-plane" ./scripts/ci/stub-control-plane.go

# --- 2. 渲染冒烟载荷 --------------------------------------------------------
# config.yaml：HTTP 控制面指向容器内的桩控制面；插件数据 Unix socket 用
# 安装目录默认值（与 manage-plugins/sdk.DefaultSocketPath 一致）。心跳/推送间隔
# 都压到最小，让冒烟在 ~15s 内收敛。
cat > "$WORK/config.yaml" <<'EOF'
# 兼容矩阵冒烟配置（manage-agent#30）：由 scripts/ci/compat-matrix.sh 渲染。
data_dir: /opt/manage-agent/data
plugins_conf_dir: /opt/manage-agent/plugin-conf
heartbeat_interval_sec: 5
gateway_addrs:
  - "127.0.0.1:9443"
log:
  level: info
  output: stdout
control_plane:
  enabled: true
  base_url: "http://127.0.0.1:18080"
  register_token: "smoke-register-token"
  heartbeat_interval_sec: 5
  execute_commands: false
  enable_ops: false
  enable_metrics: false
  enable_inventory: false
EOF

cat > "$WORK/os_monitor.yml" <<'EOF'
name: os_monitor
cron: "*/6 * * * *"
exec_path: /opt/manage-agent/plugins/os_monitor/os_monitor
args:
timeout: -1
version: v1.0.0
enable: true
run_on_boot: true
EOF

cat > "$WORK/app.conf.yml" <<'EOF'
# 冒烟用最小采集周期（容器内 /proc 可用）。
app:
  tick_interval: 1
  push_interval: 3
  log_level: "info"
cpu:
  usage:
    interval: 1
  loadavg:
    interval: 1
mem:
  usage:
    interval: 1
net:
  flow:
    interval: 1
disk:
  usage:
    interval: 5
  util:
    interval: 5
EOF

# --- 3. 进容器冒烟 ----------------------------------------------------------
log "pulling $IMAGE (pullability is part of the check)"
docker pull "$IMAGE"

log "running runtime smoke in $IMAGE"
# 挂载两处：scripts/（install.sh、manage-agent.service —— 冒烟脚本要拷进
# stage）与 scripts/ci/（compat-smoke.sh 自身）。原实现只挂 scripts/ 却执行
# /smoke/scripts/compat-smoke.sh，而该文件在 scripts/ci/ 下 ⇒ 容器内路径错位、
# exit 127，5 条发行版腿全红（#30 引入）。
docker run --rm \
    -v "$ROOT/scripts:/smoke/scripts:ro" \
    -v "$ROOT/scripts/ci:/smoke/ci:ro" \
    -v "$BIN:/smoke/bin:ro" \
    -v "$WORK:/smoke/work" \
    "$IMAGE" bash /smoke/ci/compat-smoke.sh

log "PASS: $IMAGE"
