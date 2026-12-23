#!/bin/bash
# Build OCM Agent tar.gz package for deployment on remote hosts.
#
# Environment variables:
#   GATEWAY_ADDR — control-plane address to write into config.yaml
#                  (e.g. "203.0.113.5:8989"). If unset, the template default
#                  "gateway:8989" is kept (only usable inside docker network).
#   STATIC       — set to 1 to build a statically linked agent that does not
#                  depend on the build host's libc, so one package runs on
#                  glibc (OpenCloudOS / CentOS / Ubuntu / Debian) and musl
#                  (Alpine) systems alike. Best built with a musl toolchain,
#                  e.g. inside a golang:<version>-alpine container.
#                  See Makefile for details. Default: not static.
#
# The package is named after the target architecture
# (manage-agent-linux-amd64.tar.gz / manage-agent-linux-arm64.tar.gz). Set GOARCH to
# cross-compile; a non-native build needs a matching C toolchain because the
# agent uses cgo.
#
# Examples:
#   # Production build (remote deployment):
#   GATEWAY_ADDR=203.0.113.5:8989 bash build-tar.sh
#
#   # Static build, deployable to every supported Linux distribution:
#   STATIC=1 GATEWAY_ADDR=203.0.113.5:8989 bash build-tar.sh
#
#   # Dev/local build (container-network only):
#   bash build-tar.sh
set -e

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
OUTPUT_DIR="$PROJECT_ROOT/../bin"
PACKAGE_DIR="$OUTPUT_DIR/manage-agent-package"
GATEWAY_ADDR="${GATEWAY_ADDR:-}"
STATIC="${STATIC:-0}"

# --- Pre-flight checks ---
if ! command -v make &>/dev/null; then
    echo "ERROR: make is not installed." >&2
    exit 1
fi

if ! command -v go &>/dev/null; then
    echo "ERROR: go is not installed. Please install Go >= 1.25." >&2
    exit 1
fi

if [ "$(go env GOOS)" != "linux" ]; then
    echo "ERROR: manage-agent must be built for Linux; set GOOS=linux (this host reports GOOS=$(go env GOOS))." >&2
    exit 1
fi
ARCH="$(go env GOARCH)"
PACKAGE_NAME="manage-agent-linux-${ARCH}.tar.gz"

echo "Building manage-agent for linux/${ARCH} (static=${STATIC})..."
cd "$PROJECT_ROOT"
make build

echo "Creating package..."
rm -rf "$PACKAGE_DIR"
mkdir -p "$PACKAGE_DIR"

cp "$OUTPUT_DIR/manage-agent" "$PACKAGE_DIR/"
cp "$SCRIPT_DIR/../etc/config.yaml.example" "$PACKAGE_DIR/config.yaml"
cp "$SCRIPT_DIR/install.sh" "$PACKAGE_DIR/"
cp "$SCRIPT_DIR/uninstall.sh" "$PACKAGE_DIR/"
cp "$SCRIPT_DIR/manage-agent.service" "$PACKAGE_DIR/"
cp -R "$OUTPUT_DIR/plugin-conf" "$PACKAGE_DIR"
cp -R "$OUTPUT_DIR/plugins" "$PACKAGE_DIR"

# Replace gateway address in config.yaml if GATEWAY_ADDR is set.
if [ -n "$GATEWAY_ADDR" ]; then
    sed -i "s|gateway:8989|${GATEWAY_ADDR}|" "$PACKAGE_DIR/config.yaml"
    echo "  config.yaml: gateway_addrs set to \"${GATEWAY_ADDR}\""
else
    echo ""
    echo "  ⚠  GATEWAY_ADDR 未设置。config.yaml 中 gateway_addrs 仍为 \"gateway:8989\"（仅容器网络可用）。"
    echo "     正式部署请设置 GATEWAY_ADDR，例如："
    echo "       GATEWAY_ADDR=203.0.113.5:8989 bash $0"
    echo ""
fi

# Include CA cert if available.
if [ -f "/data/manage/ca/ca.crt" ]; then
    cp /data/manage/ca/ca.crt "$PACKAGE_DIR/"
    echo "  ca.crt: included from /data/manage/ca/ca.crt"
else
    echo ""
    echo "  ⚠  /data/manage/ca/ca.crt 不存在，安装包中不含 CA 证书。"
    echo "     远程安装前请手动将控制平面的 ca.crt 拷贝到安装包目录。"
    echo ""
fi

# Generate a brief README for the person unpacking on the remote host.
cat > "$PACKAGE_DIR/README.txt" <<'EOF'
OCM Agent 安装包
================

快速安装（3 步）：

  1. 解压到临时目录：
     tar xzf manage-agent-linux-<架构>.tar.gz -C /tmp/manage-agent-install
     # 架构为 amd64 或 arm64，须与目标机器一致（uname -m：x86_64 → amd64，aarch64 → arm64）

  2. 检查 config.yaml 中 gateway_addrs 是否指向控制平面的真实地址：
     cat config.yaml | grep gateway_addrs
     # 如果仍为 "gateway:8989"，请改为控制平面 IP:端口，如 "203.0.113.5:8989"

  3. 确认 ca.crt 存在后执行安装：
     sudo bash install.sh

安装后验证：
  sudo systemctl status manage-agent
  sudo journalctl -u manage-agent -f

详细文档：docs/agent-deployment.md
EOF

chmod +x "$PACKAGE_DIR/install.sh" "$PACKAGE_DIR/uninstall.sh"

cd "$OUTPUT_DIR"
tar czf "$PACKAGE_NAME" -C manage-agent-package .
rm -rf "$PACKAGE_DIR"

echo "Package created: $OUTPUT_DIR/$PACKAGE_NAME"
