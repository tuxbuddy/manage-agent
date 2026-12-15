#!/bin/bash
# 按需抓取 exporter 桥接插件的上游二进制（manage-agent#96 D5-A：固定版本
# 官方 release + sha256 校验 + SBOM 记录）。
#
# exporter-bridge 插件本体随 make build 进 tar/镜像；**上游 exporter 二进制
# 是可选组件**——不抓取时插件配置的 exec 路径缺失 → 结构化 unsupported
# （零开销零序列，不空转）。离线包/镜像组装方按需调用本脚本预置：
#
#   bash scripts/fetch-exporters.sh [--all | node_exporter blackbox_exporter ...]
#   FETCH_EXPORTERS_DIR=/path/to/bin/plugins/node_exporter bash scripts/fetch-exporters.sh node_exporter
#
# 落位：bin/plugins/<exporter_name>/<binary>（与 exporter_bridge.yml 的
# exec.path 约定一致：bin/plugins/node_exporter/node_exporter）。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="$(dirname "$SCRIPT_DIR")"
OUT_ROOT="${FETCH_EXPORTERS_DIR:-$BASE_DIR/bin/plugins}"

# 锁定版本与官方发布物 sha256（升级时四样一起换：version / url / sha256 / 备注）。
# sha256 来源：上游 release sha256sums.txt（2026-12-16 抓取核对，记录于 SBOM：
# bin/plugins/<name>/SHA256SUMS）。
NODE_EXPORTER_VERSION="v1.13.1"
NODE_EXPORTER_SHA256_amd64="5c00c5234f1ee45900b25539a5a0ab82146a098c15c16a4ec3bc855b597a6477"
NODE_EXPORTER_SHA256_arm64="96d82b3b261803f89815b325601cbbc58f49cd8265617bfde1527211934bdd48"

usage() { echo "用法: $0 [--all|名称...]" >&2; exit 2; }

fetch_one() {
  local name="$1" version="$2" url_tmpl="$3" sha_expected="$4"
  local out_dir="$OUT_ROOT/$name"
  mkdir -p "$out_dir"
  echo "fetch $name $version -> $out_dir"
  curl -fsSL "$url_tmpl" -o "$out_dir/dl.tar.gz"
  echo "$sha_expected  $out_dir/dl.tar.gz" | sha256sum -c - >/dev/null \
    || { echo "ERROR: $name sha256 校验失败（上游 release 变更？请人工核对后更新本脚本锁定值）" >&2; exit 1; }
  tar -xzf "$out_dir/dl.tar.gz" -C "$out_dir"
  mv "$out_dir"/*/"$name" "$out_dir/$name"
  rm -rf "$out_dir/dl.tar.gz"
  sha256sum "$out_dir/$name" > "$out_dir/SHA256SUMS"
  chmod +x "$out_dir/$name"
  echo "ok: $out_dir/$name"
}

case "${1:-}" in
  node_exporter)
    case "${GOARCH:-$(uname -m)}" in
      amd64|x86_64) ARCH=amd64 ;;
      arm64|aarch64) ARCH=arm64 ;;
      *) echo "不支持的架构：${GOARCH:-$(uname -m)}" >&2; exit 1 ;;
    esac
    SHA_VAR="NODE_EXPORTER_SHA256_${ARCH}"
    fetch_one node_exporter "$NODE_EXPORTER_VERSION" \
      "https://github.com/prometheus/node_exporter/releases/download/${NODE_EXPORTER_VERSION}/node_exporter-${NODE_EXPORTER_VERSION}.linux-${ARCH}.tar.gz" \
      "${!SHA_VAR:-}"
    ;;
  --all) echo "--all 暂未启用：逐个显式抓取（node_exporter 先行，blackbox/nvidia/ipmi/process 随需要补锁定值）" >&2; exit 2 ;;
  ""|help|-h) usage ;;
  *) echo "未知 exporter：$1（候选见 exporter-bridge/conf/*.yml）" >&2; exit 2 ;;
esac
