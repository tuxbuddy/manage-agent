#!/usr/bin/env bash
# 构建 ebpf-sensor 插件（纯 Go 静态二进制，无 CGO 依赖）。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
BIN_NAME="ebpf_sensor"
OUT_DIR="${BASE_DIR}/bin/plugins/${BIN_NAME}"

mkdir -p "${OUT_DIR}" "${BASE_DIR}/bin/plugin-conf"
rm -rf "${OUT_DIR:?}"/*

cd "${SCRIPT_DIR}"
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${OUT_DIR}/${BIN_NAME}" ./cmd/sensor
cp ebpf_sensor.yml "${BASE_DIR}/bin/plugin-conf/"
echo "built ${OUT_DIR}/${BIN_NAME} (default disabled in ebpf_sensor.yml)"
