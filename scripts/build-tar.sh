#!/bin/bash
# Build Manage Agent tar.gz package for deployment on remote hosts.
#
# Environment variables:
#   CONTROL_PLANE_URL — manage-service control-plane base URL written into
#                       config.yaml (control_plane.base_url), e.g.
#                       "https://manage.example.com:18081".
#   CONTROL_PLANE_REGISTER_TOKEN — registration token written into
#                       config.yaml (control_plane.register_token); either a
#                       one-time token issued by the console or the shared
#                       AGENT_REGISTER_TOKEN.
#   CA_CERT       — path to the control-plane CA certificate; when set the
#                   file is packaged as ca.crt and installed to
#                   /opt/manage-agent/data/ca.crt.
#   STATIC        — set to 1 to build a statically linked agent that does not
#                   depend on the build host's libc, so one package runs on
#                   glibc (OpenCloudOS / CentOS / Ubuntu / Debian) and musl
#                   (Alpine) systems alike. Best built with a musl toolchain,
#                   e.g. inside a golang:<version>-alpine container.
#                   See Makefile for details. Default: not static.
#
# The package is named after the target architecture
# (manage-agent-linux-amd64.tar.gz / manage-agent-linux-arm64.tar.gz). Set GOARCH to
# cross-compile; a non-native build needs a matching C toolchain because the
# agent uses cgo.
#
# Examples:
#   # Production build (remote deployment):
#   CONTROL_PLANE_URL=https://manage.example.com:18081 \
#     CONTROL_PLANE_REGISTER_TOKEN=mrt_xxx CA_CERT=./ca.crt bash build-tar.sh
#
#   # Static build, deployable to every supported Linux distribution:
#   STATIC=1 CONTROL_PLANE_URL=https://manage.example.com:18081 \
#     CA_CERT=./ca.crt bash build-tar.sh
#
#   # Local build using the template config.yaml values:
#   bash build-tar.sh
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
OUTPUT_DIR="$PROJECT_ROOT/../bin"
PACKAGE_DIR="$OUTPUT_DIR/manage-agent-package"
CONTROL_PLANE_URL="${CONTROL_PLANE_URL:-}"
CONTROL_PLANE_REGISTER_TOKEN="${CONTROL_PLANE_REGISTER_TOKEN:-}"
CA_CERT="${CA_CERT:-}"
STATIC="${STATIC:-0}"

# Escape sed replacement metacharacters (delimiter is |).
sed_escape() {
    printf '%s' "$1" | sed -e 's/[\\&|]/\\&/g'
}

# --- Pre-flight checks ---
if ! command -v make &>/dev/null; then
    echo "ERROR: make is not installed." >&2
    exit 1
fi

if ! command -v go &>/dev/null; then
    echo "ERROR: go is not installed. Please install Go >= 1.27." >&2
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

# Write the control-plane URL/token into config.yaml.
if [ -n "$CONTROL_PLANE_URL" ]; then
    ESCAPED_URL="$(sed_escape "$CONTROL_PLANE_URL")"
    sed -i "s|base_url: \"https://manage.example.com:18081\"|base_url: \"${ESCAPED_URL}\"|" "$PACKAGE_DIR/config.yaml"
    echo "  config.yaml: control_plane.base_url set to \"${CONTROL_PLANE_URL}\""
else
    echo ""
    echo "  ⚠  CONTROL_PLANE_URL 未设置。config.yaml 中 control_plane.base_url 仍为示例值"
    echo "     \"https://manage.example.com:18081\"。"
    echo "     正式部署请设置 CONTROL_PLANE_URL，例如："
    echo "       CONTROL_PLANE_URL=https://manage.example.com:18081 bash $0"
    echo ""
fi

if [ -n "$CONTROL_PLANE_REGISTER_TOKEN" ]; then
    ESCAPED_TOKEN="$(sed_escape "$CONTROL_PLANE_REGISTER_TOKEN")"
    sed -i "s|register_token: \"\"|register_token: \"${ESCAPED_TOKEN}\"|" "$PACKAGE_DIR/config.yaml"
    echo "  config.yaml: control_plane.register_token set"
else
    echo "  ⚠  CONTROL_PLANE_REGISTER_TOKEN 未设置，安装后需在 config.yaml 中填写注册令牌。"
fi

# Include the control-plane CA certificate if provided.
if [ -n "$CA_CERT" ]; then
    if [ ! -f "$CA_CERT" ]; then
        echo "ERROR: CA_CERT not found: $CA_CERT" >&2
        exit 1
    fi
    cp "$CA_CERT" "$PACKAGE_DIR/ca.crt"
    echo "  ca.crt: included from $CA_CERT"
else
    echo ""
    echo "  ⚠  CA_CERT 未设置，安装包中不含 CA 证书。"
    echo "     远程安装前请设置 CA_CERT=/path/to/ca.crt，或手动将控制面的 ca.crt 拷贝到安装包目录。"
    echo ""
fi

# Generate a brief README for the person unpacking on the remote host.
cat > "$PACKAGE_DIR/README.txt" <<'EOF'
Manage Agent 安装包
===================

快速安装（3 步）：

  1. 解压到临时目录：
     tar xzf manage-agent-linux-<架构>.tar.gz -C /tmp/manage-agent-install
     # 架构为 amd64 或 arm64，须与目标机器一致（uname -m：x86_64 → amd64，aarch64 → arm64）

  2. 检查 config.yaml 中的 control_plane 配置：
     grep -A4 '^control_plane:' config.yaml
     # enabled 必须为 true；base_url 指向 manage-service 控制面地址（如 https://192.0.2.10:18081）；
     # register_token 填写控制台签发的一次性令牌或共享注册令牌。

  3. 确认 ca.crt 存在后执行安装：
     sudo bash install.sh

安装后验证：
  sudo systemctl status manage-agent
  sudo journalctl -u manage-agent -f

详细文档：仓库 docs/deployment.md
EOF

chmod +x "$PACKAGE_DIR/install.sh" "$PACKAGE_DIR/uninstall.sh"

cd "$OUTPUT_DIR"
tar czf "$PACKAGE_NAME" -C manage-agent-package .
rm -rf "$PACKAGE_DIR"

echo "Package created: $OUTPUT_DIR/$PACKAGE_NAME"
