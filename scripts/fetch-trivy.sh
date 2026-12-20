#!/bin/bash
# 抓取 trivy 二进制（vuln-scanner 插件的上游组件，manage-agent#123：固定版本
# 官方 release + 上游 checksums.txt 校验 + SBOM 记录）。
#
# 与 fetch-exporters.sh 同构：**trivy 是可选组件**——不抓取时插件
# 结构化 unsupported（零开销零序列，不空转）。离线包/镜像组装方按需调用：
#
#   bash scripts/fetch-trivy.sh
#   FETCH_TRIVY_DIR=/path/to/bin/plugins/vuln_scanner bash scripts/fetch-trivy.sh
#
# 落位：bin/plugins/vuln_scanner/trivy（与 vuln_scanner.yml 的
# vuln_scanner.trivy_path 约定一致）。
#
# 锁定版本（升级时同步更新 version 与注释；sha256 每次构建时从上游
# checksums.txt 现场核对，核对记录写 bin/plugins/vuln_scanner/SHA256SUMS）。
# v0.77.0（2026-12-20 核对：Linux-64bit c9504e6f… / Linux-ARM64 fd74c025…，
# 来源 trivy_0.77.0_checksums.txt）。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="$(dirname "$SCRIPT_DIR")"
OUT_DIR="${FETCH_TRIVY_DIR:-$BASE_DIR/bin/plugins/vuln_scanner}"
TRIVY_VERSION="v0.77.0"

case "${GOARCH:-$(uname -m)}" in
  amd64|x86_64) ARCH_NAME="Linux-64bit" ;;
  arm64|aarch64) ARCH_NAME="Linux-ARM64" ;;
  *) echo "不支持的架构：${GOARCH:-$(uname -m)}" >&2; exit 1 ;;
esac

mkdir -p "$OUT_DIR"
DL_URL="https://github.com/aquasecurity/trivy/releases/download/${TRIVY_VERSION}/trivy_${TRIVY_VERSION#v}_${ARCH_NAME}.tar.gz"
CHECKSUMS_URL="https://github.com/aquasecurity/trivy/releases/download/${TRIVY_VERSION}/trivy_${TRIVY_VERSION#v}_checksums.txt"

echo "fetch trivy ${TRIVY_VERSION} (${ARCH_NAME}) -> $OUT_DIR"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
curl -fsSL "$DL_URL" -o "$TMP/dl.tar.gz"
curl -fsSL "$CHECKSUMS_URL" -o "$TMP/checksums.txt"
# 与上游 checksums.txt 核对（同一 release 域名获取，文件名行精确匹配）。
grep "  trivy_${TRIVY_VERSION#v}_${ARCH_NAME}.tar.gz$" "$TMP/checksums.txt" \
  | sed "s|  trivy_${TRIVY_VERSION#v}_${ARCH_NAME}.tar.gz|  $TMP/dl.tar.gz|" \
  | sha256sum -c - >/dev/null \
  || { echo "ERROR: trivy sha256 校验失败（上游 release 变更？请人工核对后更新锁定版本）" >&2; exit 1; }
tar -xzf "$TMP/dl.tar.gz" -C "$TMP"
mv "$TMP/trivy" "$OUT_DIR/trivy"
# SBOM 记录：本地二进制哈希 + 所用上游校验文件。
sha256sum "$OUT_DIR/trivy" > "$OUT_DIR/SHA256SUMS"
cp "$TMP/checksums.txt" "$OUT_DIR/trivy_${TRIVY_VERSION#v}_checksums.txt"
chmod +x "$OUT_DIR/trivy"
echo "ok: $OUT_DIR/trivy"
