#!/usr/bin/env bash
# fetch-plugins.sh — 确保本机存在 manage-plugins 插件仓检出，并把其路径打印到 stdout。
#
# 插件已拆到独立仓库 tuxbuddy/manage-plugins（SDK / 协议 / 共享库 / 内置插件
# 独立迭代）。构建脚本（Makefile、compat 矩阵、k8s-enrichment e2e 等）通过本
# 脚本拿到插件仓目录，再在插件仓内构建：
#
#   PLUGINS_DIR="$(bash scripts/fetch-plugins.sh)"
#
# 环境变量：
#   PLUGINS_DIR      插件仓检出路径（缺省 <本仓父目录>/manage-plugins）；存在即复用
#   PLUGINS_VERSION  目录不存在时按该根 tag 浅克隆（缺省 v0.2.0，随宿主版本钉住）
#   PLUGINS_REPO     克隆源（缺省 https://github.com/tuxbuddy/manage-plugins.git）
#
# 离线环境：预先在本地放好 manage-plugins 检出并通过 PLUGINS_DIR 指过去即可，
# 本脚本不会联网。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PLUGINS_DIR="${PLUGINS_DIR:-$ROOT/../manage-plugins}"
PLUGINS_VERSION="${PLUGINS_VERSION:-v0.2.0}"
PLUGINS_REPO="${PLUGINS_REPO:-https://github.com/tuxbuddy/manage-plugins.git}"

if [ ! -f "$PLUGINS_DIR/Makefile" ]; then
    echo "[fetch-plugins] 未找到插件仓（${PLUGINS_DIR}），按 $PLUGINS_VERSION 克隆 $PLUGINS_REPO" >&2
    git clone --quiet --depth 1 --branch "$PLUGINS_VERSION" "$PLUGINS_REPO" "$PLUGINS_DIR" >&2
fi

echo "$PLUGINS_DIR"
