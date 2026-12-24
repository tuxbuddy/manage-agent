#!/bin/bash
# Manage Agent install script
set -e

INSTALL_DIR="/opt/manage-agent"

# --- Pre-flight checks ---
if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: This script must be run as root (sudo bash install.sh)" >&2
    exit 1
fi

if [ ! -f "manage-agent" ]; then
    echo "ERROR: manage-agent binary not found in current directory." >&2
    echo "  Please run this script from the extracted package directory." >&2
    exit 1
fi

if [ ! -f "config.yaml" ]; then
    echo "ERROR: config.yaml not found in current directory." >&2
    exit 1
fi

if ! command -v systemctl &>/dev/null; then
    echo "ERROR: systemctl not found. This script requires systemd." >&2
    exit 1
fi

# --- Optional tools used by the sysinfo collector ---
# 采集插件的部分指标依赖系统工具；缺失时只是对应指标为空，不影响 Agent 运行。
# RHEL 系（OpenCloudOS / CentOS）默认自带这些工具，Debian 系的极简安装可能没有。
missing_tools=""
for tool in dmidecode lspci sysctl; do
    command -v "$tool" >/dev/null 2>&1 || missing_tools="$missing_tools $tool"
done
if [ -n "$missing_tools" ]; then
    # suggest_packages PKG_MGR — 按包管理器把缺失的工具映射成包名（apt | rpm）
    suggest_packages() {
        local tool pkg pkgs=""
        for tool in $missing_tools; do
            case "$tool" in
                dmidecode) pkg="dmidecode" ;;
                lspci) pkg="pciutils" ;;
                sysctl) if [ "$1" = "apt" ]; then pkg="procps"; else pkg="procps-ng"; fi ;;
            esac
            pkgs="$pkgs $pkg"
        done
        echo "$pkgs"
    }
    echo ""
    echo "  ℹ  系统缺少可选工具:$missing_tools"
    echo "     相关采集指标（内存插槽 / BIOS 与主板详情、PCI 设备、内核参数）将为空，不影响 Agent 运行。"
    if command -v apt-get &>/dev/null; then
        echo "     建议安装: apt-get install -y$(suggest_packages apt)"
    elif command -v dnf &>/dev/null; then
        echo "     建议安装: dnf install -y$(suggest_packages rpm)"
    elif command -v yum &>/dev/null; then
        echo "     建议安装: yum install -y$(suggest_packages rpm)"
    fi
fi

# --- Check control_plane configuration ---
if grep -q 'manage.example.com:18081' config.yaml 2>/dev/null; then
    echo ""
    echo "  ⚠  config.yaml 中 control_plane.base_url 仍为示例地址 https://manage.example.com:18081。"
    echo "     正式部署请先改为 manage-service 控制面的实际地址，例如："
    echo "       sed -i 's|https://manage.example.com:18081|https://203.0.113.5:18081|' config.yaml"
    echo ""
fi
if grep -q 'register_token: ""' config.yaml 2>/dev/null; then
    echo ""
    echo "  ⚠  config.yaml 中 control_plane.register_token 为空。"
    echo "     请填写控制台签发的一次性令牌或共享注册令牌，否则首次注册会被拒绝。"
    echo ""
fi

# --- Install ---
echo "Installing Manage Agent to $INSTALL_DIR..."

mkdir -p "$INSTALL_DIR/data"
cp manage-agent "$INSTALL_DIR/"
chmod +x "$INSTALL_DIR/manage-agent"
cp config.yaml "$INSTALL_DIR/"

# Optional files: plugins, ca.crt
[ -d "plugins" ] && cp -R plugins "$INSTALL_DIR/" || true
[ -d "plugin-conf" ] && cp -R plugin-conf "$INSTALL_DIR/" || true

if [ -f "ca.crt" ]; then
    cp ca.crt "$INSTALL_DIR/data/"
    echo "  ca.crt installed to $INSTALL_DIR/data/"
else
    echo ""
    echo "  ⚠  ca.crt 不存在。Agent 启动时将无法验证控制面证书。"
    echo "     请从控制面部署处拷贝 ca.crt 到 $INSTALL_DIR/data/，或配置 control_plane.ca_file。"
    echo ""
fi

# Install systemd service.
if [ ! -f "manage-agent.service" ]; then
    echo "ERROR: manage-agent.service not found in current directory." >&2
    exit 1
fi
cp manage-agent.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable manage-agent
systemctl start manage-agent

echo ""
echo "Manage Agent installed and started."
echo "  Check status:  systemctl status manage-agent"
echo "  View logs:     journalctl -u manage-agent -f"
