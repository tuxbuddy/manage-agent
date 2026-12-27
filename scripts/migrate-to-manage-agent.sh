#!/bin/bash
# 存量节点迁移脚本：把 ocm-agent 就地升级为 manage-agent。
#
# 做的事：
#   1. 停用并移除旧的 ocm-agent 单元；
#   2. 把 /opt/ocm-agent 整体搬到 /opt/manage-agent（保留 agent 身份与证书，
#      因此控制面上仍是同一个节点，不会重复注册）；
#   3. 改写配置里的旧路径（数据目录、插件目录、套接字、cgroup）；
#   4. 安装新的 manage-agent 二进制与单元并启动；
#   5. 校验服务状态，失败时给出回滚命令。
#
# 用法（在解包后的安装包目录内，以 root 执行）：
#   sudo bash migrate-to-manage-agent.sh
set -euo pipefail

OLD_DIR="/opt/ocm-agent"
NEW_DIR="/opt/manage-agent"
OLD_UNIT="/etc/systemd/system/ocm-agent.service"
NEW_UNIT="/etc/systemd/system/manage-agent.service"
OLD_TASKS="/var/lib/ocm-agent"
NEW_TASKS="/var/lib/manage-agent"

log() { echo "[migrate] $*"; }
die() { echo "[migrate] ERROR: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "需要 root 权限（sudo bash $0）"
command -v systemctl >/dev/null 2>&1 || die "未找到 systemctl，本脚本只支持 systemd 主机"

if systemctl is-active --quiet manage-agent && [ -f "$NEW_UNIT" ]; then
    log "manage-agent 已在运行，无需迁移"
    exit 0
fi

[ -f "$NEW_DIR/manage-agent" ] || [ -f "./manage-agent" ] || die "当前目录缺少 manage-agent 二进制"
[ -f "./manage-agent.service" ] || die "当前目录缺少 manage-agent.service"
[ -f "$NEW_DIR/config.yaml" ] || [ -f "$OLD_DIR/config.yaml" ] || [ -f "./config.yaml" ] || die "未找到 config.yaml"

# --- 1. 停用旧单元 ---
if systemctl list-unit-files 2>/dev/null | grep -q '^ocm-agent\.service'; then
    log "停止旧的 ocm-agent 服务"
    systemctl stop ocm-agent || true
    systemctl disable ocm-agent || true
fi
if [ -f "$OLD_UNIT" ]; then
    log "移除旧单元文件 ${OLD_UNIT}（备份为 $OLD_UNIT.bak）"
    mv "$OLD_UNIT" "$OLD_UNIT.bak"
fi

# --- 2. 迁移安装目录 ---
if [ -d "$OLD_DIR" ] && [ ! -d "$NEW_DIR" ]; then
    log "搬迁 $OLD_DIR → $NEW_DIR"
    # 旧目录可能被 chattr +i 保护（防止误删），先解锁
    chattr -i "$OLD_DIR" 2>/dev/null || true
    mv "$OLD_DIR" "$NEW_DIR"
elif [ -d "$OLD_DIR" ] && [ -d "$NEW_DIR" ]; then
    log "目标目录已存在，保留原样；旧目录留在 $OLD_DIR 供比对"
fi
mkdir -p "$NEW_DIR/data"

if [ -d "$OLD_TASKS" ] && [ ! -d "$NEW_TASKS" ]; then
    log "搬迁任务工作目录 $OLD_TASKS → $NEW_TASKS"
    mv "$OLD_TASKS" "$NEW_TASKS"
fi

# --- 3. 安装新二进制与单元 ---
cp ./manage-agent "$NEW_DIR/manage-agent"
chmod +x "$NEW_DIR/manage-agent"

if [ ! -f "$NEW_DIR/config.yaml" ]; then
    cp ./config.yaml "$NEW_DIR/config.yaml"
fi

log "改写配置中的旧路径"
sed -i \
    -e "s|$OLD_DIR|$NEW_DIR|g" \
    -e "s|/var/lib/ocm-agent|$NEW_TASKS|g" \
    -e "s|/sys/fs/cgroup/ocm-agent|/sys/fs/cgroup/manage-agent|g" \
    "$NEW_DIR/config.yaml"

# 插件配置目录同样可能写死了旧路径
if [ -d "$NEW_DIR/plugin-conf" ]; then
    find "$NEW_DIR/plugin-conf" -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 |
        xargs -0 -r sed -i -e "s|$OLD_DIR|$NEW_DIR|g"
fi

cp ./manage-agent.service "$NEW_UNIT"
systemctl daemon-reload

# --- 4. 启动与校验 ---
log "启动 manage-agent"
systemctl enable manage-agent >/dev/null
systemctl start manage-agent

sleep 2
if systemctl is-active --quiet manage-agent; then
    log "迁移完成，manage-agent 正在运行"
    echo
    echo "  状态: systemctl status manage-agent"
    echo "  日志: journalctl -u manage-agent -f"
    echo "  回滚: systemctl disable --now manage-agent && mv $NEW_DIR $OLD_DIR && mv $OLD_UNIT.bak $OLD_UNIT && systemctl daemon-reload"
    exit 0
fi

echo "[migrate] ERROR: manage-agent 启动失败，以下是最近日志：" >&2
journalctl -u manage-agent -n 30 --no-pager >&2 || true
echo >&2
echo "回滚命令：" >&2
echo "  systemctl disable --now manage-agent" >&2
echo "  rm -f $NEW_UNIT && mv $NEW_UNIT.bak $OLD_UNIT" >&2
echo "  [ -d $NEW_DIR ] && mv $NEW_DIR $OLD_DIR" >&2
echo "  systemctl daemon-reload && systemctl enable --now ocm-agent" >&2
exit 1
