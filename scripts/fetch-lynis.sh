#! /bin/bash
# fetch-lynis.sh — 抓取锁定版本 Lynis（纯 shell 分发，GPLv3）并核对哈希，
# 解包落位 bin/plugins/baseline_scanner/lynis/。
#
# 与 fetch-trivy.sh 同思路：可选组件——脚本缺席/未执行不阻塞构建，插件
# 运行期对缺席结构化 unsupported（engine=auto 时回落 oscap；双缺席退出）。
# 上游（CISOfy）release 无 checksums.txt，哈希钉死为本脚本 pin 时记录的
# 官方 tarball SHA256；升级版本时同步更新两个常量。
#
# 用法：scripts/fetch-lynis.sh [目标目录]
#   目标目录缺省 = 仓根 bin/plugins/baseline_scanner/lynis

set -euo pipefail

LYNIS_VERSION="3.1.7"
# pin 时对 https://github.com/CISOfy/lynis/archive/refs/tags/<ver>.tar.gz 的 sha256：
LYNIS_SHA256="48d829d0dc2c583a3e838cc09a7190b69a3af844bcb913c7cf9c0226b04b95c5"

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
DEST_DIR="${1:-${SCRIPT_DIR}/../bin/plugins/baseline_scanner/lynis}"
TMP_DIR=$(mktemp -d)
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[fetch-lynis] version=${LYNIS_VERSION} dest=${DEST_DIR}"

TARBALL="${TMP_DIR}/lynis-${LYNIS_VERSION}.tar.gz"
curl -fsSL --retry 3 -o "${TARBALL}" \
  "https://github.com/CISOfy/lynis/archive/refs/tags/${LYNIS_VERSION}.tar.gz"

ACTUAL=$(sha256sum "${TARBALL}" | awk '{print $1}')
if [ "${ACTUAL}" != "${LYNIS_SHA256}" ]; then
    echo "[fetch-lynis] sha256 mismatch: want ${LYNIS_SHA256} got ${ACTUAL}" >&2
    exit 1
fi
echo "[fetch-lynis] sha256 ok"

mkdir -p "${DEST_DIR}"
tar -xzf "${TARBALL}" -C "${TMP_DIR}"
# lynis 可执行 + include/db 同目录布局原样落位（audit system 以 cwd 解析 include/）。
cp -R "${TMP_DIR}/lynis-${LYNIS_VERSION}/." "${DEST_DIR}/"

# 许可声明随分发（GPLv3，上游 LICENSE 随 tarball 自带，确认在位）。
if [ ! -f "${DEST_DIR}/LICENSE" ]; then
    echo "[fetch-lynis] LICENSE missing from upstream tarball" >&2
    exit 1
fi

# 附哈希记录文件（审计/复核用）。
printf '%s  lynis-%s.tar.gz\n' "${LYNIS_SHA256}" "${LYNIS_VERSION}" > "${DEST_DIR}/SHA256SUMS"

echo "[fetch-lynis] installed to ${DEST_DIR}"
